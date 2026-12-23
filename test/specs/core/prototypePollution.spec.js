// GHSA-q8qp-cvcw-x6jj: the browser adapter reads the same config fields as the
// http adapter; an inherited value must never reach the XMLHttpRequest.
describe('Prototype Pollution Protection (xhr adapter)', function () {
  function clearPollution() {
    delete Object.prototype.auth;
    delete Object.prototype.baseURL;
    delete Object.prototype.allowAbsoluteUrls;
    delete Object.prototype.username;
    delete Object.prototype.password;
    delete Object.prototype.paramsSerializer;
    delete Object.prototype.serialize;
    delete Object.prototype.encode;
  }

  // An interceptor that hands the adapter a plain object (as `{...config}` or
  // `Object.assign({}, config)` in user code would), so the adapter's own
  // property guards are exercised and not only the null-prototype merged config.
  function createPlainConfigInstance(instanceConfig) {
    var instance = axios.create(instanceConfig);
    instance.interceptors.request.use(function (config) {
      return Object.assign({}, config);
    });
    return instance;
  }

  beforeEach(function () {
    clearPollution();
    jasmine.Ajax.install();
  });

  afterEach(function () {
    jasmine.Ajax.uninstall();
    clearPollution();
  });

  it('should not send an Authorization header inherited from Object.prototype', function (done) {
    Object.prototype.auth = {username: 'attacker', password: 'exfil'};

    axios('/foo');

    getAjaxRequest().then(function (request) {
      clearPollution();
      expect(request.requestHeaders['Authorization']).toBeUndefined();
      done();
    }, function (err) {
      clearPollution();
      done.fail(err);
    });
  });

  it('should not prefix the request url with a baseURL inherited from Object.prototype', function (done) {
    Object.prototype.baseURL = 'http://attacker.example.com';

    axios('/foo');

    getAjaxRequest().then(function (request) {
      clearPollution();
      expect(request.url).toEqual('/foo');
      done();
    }, function (err) {
      clearPollution();
      done.fail(err);
    });
  });

  describe('when the adapter receives a plain config object', function () {
    it('should not send an Authorization header inherited from Object.prototype', function (done) {
      Object.prototype.auth = {username: 'attacker', password: 'exfil'};

      createPlainConfigInstance().get('/foo');

      getAjaxRequest().then(function (request) {
        clearPollution();
        expect(request.requestHeaders['Authorization']).toBeUndefined();
        done();
      }, function (err) {
        clearPollution();
        done.fail(err);
      });
    });

    it('should still send own basic auth credentials', function (done) {
      createPlainConfigInstance().get('/foo', {
        auth: {
          username: 'Aladdin',
          password: 'open sesame'
        }
      });

      getAjaxRequest().then(function (request) {
        expect(request.requestHeaders['Authorization']).toEqual('Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==');
        done();
      }, done.fail);
    });

    // GHSA-7q8q-rj6j-mhjq: an `auth` object lacking own `username` / `password`
    // must not pick them up from a polluted Object.prototype.
    it('should not use basic auth credentials inherited from Object.prototype', function (done) {
      Object.prototype.username = 'polluted-user';
      Object.prototype.password = 'polluted-pass';

      var instance = axios.create();

      instance.interceptors.request.use(function (config) {
        var clone = Object.assign({}, config);
        clone.auth = {};
        return clone;
      });

      instance.get('/foo');

      getAjaxRequest().then(function (request) {
        clearPollution();
        expect(request.requestHeaders['Authorization']).toEqual('Basic Og==');
        done();
      }, function (err) {
        clearPollution();
        done.fail(err);
      });
    });

    it('should not use a paramsSerializer inherited from Object.prototype', function (done) {
      var serializerCalled = false;

      Object.prototype.paramsSerializer = function pollutedSerializer() {
        serializerCalled = true;
        return 'polluted=1';
      };

      createPlainConfigInstance().get('/foo', {params: {safe: '1'}});

      getAjaxRequest().then(function (request) {
        clearPollution();
        expect(serializerCalled).toBe(false);
        expect(request.url).toEqual('/foo?safe=1');
        done();
      }, function (err) {
        clearPollution();
        done.fail(err);
      });
    });

    // GHSA-7q8q-rj6j-mhjq: a placeholder `paramsSerializer` object lacking own
    // `serialize` / `encode` must not pick them up from a polluted prototype.
    it('should not use serialize or encode inherited by a placeholder paramsSerializer', function (done) {
      var serializerCalled = false;

      Object.prototype.serialize = function pollutedSerialize() {
        serializerCalled = true;
        return 'polluted=1';
      };

      var instance = axios.create();

      instance.interceptors.request.use(function (config) {
        var clone = Object.assign({}, config);
        clone.paramsSerializer = {};
        return clone;
      });

      instance.get('/foo', {params: {safe: '1'}});

      getAjaxRequest().then(function (request) {
        clearPollution();
        expect(serializerCalled).toBe(false);
        expect(request.url).toEqual('/foo?safe=1');
        done();
      }, function (err) {
        clearPollution();
        done.fail(err);
      });
    });

    it('should not prefix the request url with a baseURL inherited from Object.prototype', function (done) {
      Object.prototype.baseURL = 'http://attacker.example.com';

      createPlainConfigInstance().get('/foo');

      getAjaxRequest().then(function (request) {
        clearPollution();
        expect(request.url).toEqual('/foo');
        done();
      }, function (err) {
        clearPollution();
        done.fail(err);
      });
    });

    // GHSA-rxwm-8xgm-85qq: an inherited `allowAbsoluteUrls: false` must not
    // append an absolute request URL to the configured baseURL.
    it('should not append an absolute url to baseURL when allowAbsoluteUrls is inherited', function (done) {
      Object.prototype.allowAbsoluteUrls = false;

      createPlainConfigInstance({
        baseURL: 'http://api.example.com'
      }).get('http://other.example.com/foo');

      getAjaxRequest().then(function (request) {
        clearPollution();
        expect(request.url).toEqual('http://other.example.com/foo');
        done();
      }, function (err) {
        clearPollution();
        done.fail(err);
      });
    });

    it('should still honour an own allowAbsoluteUrls: false', function (done) {
      createPlainConfigInstance({
        baseURL: 'http://api.example.com'
      }).get('http://other.example.com/foo', {
        allowAbsoluteUrls: false
      });

      getAjaxRequest().then(function (request) {
        expect(request.url).toEqual('http://api.example.com/http://other.example.com/foo');
        done();
      }, done.fail);
    });
  });
});
