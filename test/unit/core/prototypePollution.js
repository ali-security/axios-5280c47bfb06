"use strict";

var assert = require('assert');
var fs = require('fs');
var http = require('http');
var os = require('os');
var path = require('path');
var axios = require('../../../index');
var utils = require('../../../lib/utils');
var mergeConfig = require('../../../lib/core/mergeConfig');
var dispatchRequest = require('../../../lib/core/dispatchRequest');
var defaults = require('../../../lib/defaults');
var validator = require('../../../lib/helpers/validator');
var AxiosError = require('../../../lib/core/AxiosError');

describe("Prototype Pollution Protection", function () {
  function clearPollution() {
    delete Object.prototype.polluted;
    delete Object.prototype.transport;
    delete Object.prototype.transformRequest;
    delete Object.prototype.transformResponse;
    delete Object.prototype.validateStatus;
    delete Object.prototype.auth;
    delete Object.prototype.username;
    delete Object.prototype.password;
    delete Object.prototype.headers;
    delete Object.prototype.common;
    delete Object.prototype.get;
    delete Object.prototype.set;
    delete Object.prototype.post;
    delete Object.prototype.formSerializer;
    delete Object.prototype.env;
    delete Object.prototype.parseReviver;
    delete Object.prototype.adapter;
    delete Object.prototype.data;
    delete Object.prototype.proxy;
    delete Object.prototype.baseURL;
    delete Object.prototype.url;
    delete Object.prototype.allowAbsoluteUrls;
    delete Object.prototype.socketPath;
    delete Object.prototype.beforeRedirect;
    delete Object.prototype.insecureHTTPParser;
    delete Object.prototype.timeout;
    delete Object.prototype.paramsSerializer;
    delete Object.prototype.serialize;
    delete Object.prototype.encode;
    delete Object.prototype.method;
    delete Object.prototype.config;
    delete Object.prototype.host;
    delete Object.prototype.followRedirects;
    delete Object.prototype.pathname;
    delete Object.prototype.trackRedirects;
    delete Object.prototype.sensitiveHeaders;
    delete Object.prototype.hostname;
    delete Object.prototype.port;
    delete Object.prototype.query;
    delete Object.prototype.search;
    delete Object.prototype.hash;
    delete Object.prototype.synchronous;
    delete Object.prototype.runWhen;
  }

  function stubAdapter(store) {
    return function adapter(config) {
      store.config = config;

      return Promise.resolve({
        data: '',
        status: 200,
        statusText: 'OK',
        headers: {},
        config: config
      });
    };
  }

  beforeEach(clearPollution);
  afterEach(clearPollution);

  describe("utils.merge", function () {
    it("should filter __proto__ key at top level", function () {
      const result = utils.merge(
        {},
        { __proto__: { polluted: "yes" }, safe: "value" },
      );

      assert.strictEqual(Object.prototype.polluted, undefined);
      assert.strictEqual(result.safe, "value");
      assert.strictEqual(Object.prototype.hasOwnProperty.call(result, "__proto__"), false);
    });

    it("should filter constructor key at top level", function () {
      const result = utils.merge(
        {},
        { constructor: { polluted: "yes" }, safe: "value" },
      );

      assert.strictEqual(result.safe, "value");
      assert.strictEqual(Object.prototype.hasOwnProperty.call(result, "constructor"), false);
    });

    it("should filter prototype key at top level", function () {
      const result = utils.merge(
        {},
        { prototype: { polluted: "yes" }, safe: "value" },
      );

      assert.strictEqual(result.safe, "value");
      assert.strictEqual(Object.prototype.hasOwnProperty.call(result, "prototype"), false);
    });

    it("should filter __proto__ key in nested objects", function () {
      const result = utils.merge(
        {},
        {
          headers: {
            __proto__: { polluted: "nested" },
            "Content-Type": "application/json",
          },
        },
      );

      assert.strictEqual(Object.prototype.polluted, undefined);
      assert.strictEqual(result.headers["Content-Type"], "application/json");
      assert.strictEqual(Object.prototype.hasOwnProperty.call(result.headers, "__proto__"), false);
    });

    it("should filter constructor key in nested objects", function () {
      const result = utils.merge(
        {},
        {
          headers: {
            constructor: { prototype: { polluted: "nested" } },
            "Content-Type": "application/json",
          },
        },
      );

      assert.strictEqual(Object.prototype.polluted, undefined);
      assert.strictEqual(result.headers["Content-Type"], "application/json");
      assert.strictEqual(Object.prototype.hasOwnProperty.call(result.headers, "constructor"), false);
    });

    it("should filter prototype key in nested objects", function () {
      const result = utils.merge(
        {},
        {
          headers: {
            prototype: { polluted: "nested" },
            "Content-Type": "application/json",
          },
        },
      );

      assert.strictEqual(result.headers["Content-Type"], "application/json");
      assert.strictEqual(Object.prototype.hasOwnProperty.call(result.headers, "prototype"), false);
    });

    it("should filter dangerous keys in deeply nested objects", function () {
      const result = utils.merge(
        {},
        {
          level1: {
            level2: {
              __proto__: { polluted: "deep" },
              prototype: { polluted: "deep" },
              safe: "value",
            },
          },
        },
      );

      assert.strictEqual(Object.prototype.polluted, undefined);
      assert.strictEqual(result.level1.level2.safe, "value");
      assert.strictEqual(
        Object.prototype.hasOwnProperty.call(result.level1.level2, "__proto__"),
        false,
      );
    });

    it("should still merge regular properties correctly", function () {
      const result = utils.merge({ a: 1, b: { c: 2 } }, { b: { d: 3 }, e: 4 });

      assert.strictEqual(result.a, 1);
      assert.strictEqual(result.b.c, 2);
      assert.strictEqual(result.b.d, 3);
      assert.strictEqual(result.e, 4);
    });

    it("should handle JSON.parse payloads safely", function () {
      const malicious = JSON.parse('{"__proto__": {"polluted": "yes"}}');
      const result = utils.merge({}, malicious);

      assert.strictEqual(Object.prototype.polluted, undefined);
      assert.strictEqual(Object.prototype.hasOwnProperty.call(result, "__proto__"), false);
    });

    it("should handle nested JSON.parse payloads safely", function () {
      const malicious = JSON.parse(
        '{"headers": {"constructor": {"prototype": {"polluted": "yes"}}}}',
      );
      const result = utils.merge({}, malicious);

      assert.strictEqual(Object.prototype.polluted, undefined);
      assert.strictEqual(Object.prototype.hasOwnProperty.call(result.headers, "constructor"), false);
    });

    it("should return a result that does not inherit from Object.prototype", function () {
      Object.prototype.polluted = "attacker";

      const result = utils.merge({}, { safe: "value" });

      assert.strictEqual(Object.getPrototypeOf(result), null);
      assert.strictEqual(result.polluted, undefined);
      assert.strictEqual(result.safe, "value");
    });

    it("should not merge into a target inherited from Object.prototype", function () {
      Object.prototype.headers = { "x-polluted": "yes" };

      const result = utils.merge({}, { headers: { Accept: "application/json" } });

      assert.strictEqual(result.headers.Accept, "application/json");
      assert.strictEqual(result.headers["x-polluted"], undefined);
    });

    it("should create nested plain objects that do not inherit proxy credentials", function () {
      Object.prototype.auth = "polluted";
      Object.prototype.username = "polluted-user";
      Object.prototype.password = "polluted-pass";

      const result = utils.merge({}, {
        proxy: {
          host: "localhost",
          nested: {
            enabled: true,
          },
        },
      });

      assert.strictEqual(Object.getPrototypeOf(result.proxy), null);
      assert.strictEqual(Object.getPrototypeOf(result.proxy.nested), null);
      assert.strictEqual(result.proxy.auth, undefined);
      assert.strictEqual(result.proxy.username, undefined);
      assert.strictEqual(result.proxy.password, undefined);
      assert.strictEqual(result.proxy.nested.auth, undefined);
    });

    it("should not copy polluted inherited header buckets into nested headers", function () {
      Object.prototype.common = { "x-polluted-common": "yes" };
      Object.prototype.get = { "x-polluted-get": "yes" };

      const result = utils.merge({}, {
        headers: {
          common: {
            Accept: "application/json",
          },
          get: {
            "x-own-get": "yes",
          },
        },
      });

      assert.strictEqual(result.headers.common.Accept, "application/json");
      assert.strictEqual(result.headers.get["x-own-get"], "yes");
      assert.strictEqual(result.headers.common["x-polluted-common"], undefined);
      assert.strictEqual(result.headers.get["x-polluted-get"], undefined);
      assert.strictEqual(Object.getPrototypeOf(result.headers), null);
      assert.strictEqual(Object.getPrototypeOf(result.headers.common), null);
      assert.strictEqual(Object.getPrototypeOf(result.headers.get), null);
    });
  });

  describe("mergeConfig", function () {
    it("should filter dangerous keys at top level", function () {
      const result = mergeConfig(
        {},
        {
          __proto__: { polluted: "yes" },
          constructor: { polluted: "yes" },
          prototype: { polluted: "yes" },
          url: "/api/test",
        },
      );

      assert.strictEqual(Object.prototype.polluted, undefined);
      assert.strictEqual(result.url, "/api/test");
      var hasOwn = Object.prototype.hasOwnProperty;
      assert.strictEqual(hasOwn.call(result, "__proto__"), false);
      assert.strictEqual(hasOwn.call(result, "constructor"), false);
      assert.strictEqual(hasOwn.call(result, "prototype"), false);
    });

    it("should filter dangerous keys in headers", function () {
      const result = mergeConfig(
        {},
        {
          headers: {
            __proto__: { polluted: "yes" },
            "Content-Type": "application/json",
          },
        },
      );

      assert.strictEqual(Object.prototype.polluted, undefined);
      assert.strictEqual(result.headers["Content-Type"], "application/json");
      assert.strictEqual(Object.prototype.hasOwnProperty.call(result.headers, "__proto__"), false);
    });

    it("should filter dangerous keys in custom config properties", function () {
      const result = mergeConfig(
        {},
        {
          customProp: {
            __proto__: { polluted: "yes" },
            safe: "value",
          },
        },
      );

      assert.strictEqual(Object.prototype.polluted, undefined);
      assert.strictEqual(result.customProp.safe, "value");
      assert.strictEqual(Object.prototype.hasOwnProperty.call(result.customProp, "__proto__"), false);
    });

    it("should create nested plain config objects that do not inherit proxy credentials", function () {
      Object.prototype.auth = "polluted";
      Object.prototype.username = "polluted-user";
      Object.prototype.password = "polluted-pass";

      const result = mergeConfig({}, {
        proxy: {
          host: "localhost",
          port: 4000,
        },
      });

      assert.strictEqual(Object.getPrototypeOf(result.proxy), null);
      assert.strictEqual(result.proxy.auth, undefined);
      assert.strictEqual(result.proxy.username, undefined);
      assert.strictEqual(result.proxy.password, undefined);
    });

    it("should not inherit transport from Object.prototype", function () {
      var polluted = { request: function () {} };
      Object.prototype.transport = polluted;
      const result = mergeConfig({}, { url: "/a" });
      assert.strictEqual(result.hasOwnProperty("transport"), false);
      assert.strictEqual(
        Object.prototype.hasOwnProperty.call(result, "transport"),
        false
      );
      // Reading via the prototype chain must not surface the polluted value.
      assert.strictEqual(result.transport, undefined);
      assert.notStrictEqual(result.transport, polluted);
    });

    it("should not inherit transformRequest from Object.prototype", function () {
      var polluted = function () { return "hijacked"; };
      Object.prototype.transformRequest = polluted;
      const result = mergeConfig({}, { url: "/a" });
      assert.strictEqual(
        Object.prototype.hasOwnProperty.call(result, "transformRequest"),
        false
      );
      assert.strictEqual(result.transformRequest, undefined);
      assert.notStrictEqual(result.transformRequest, polluted);
    });

    it("should not inherit transformResponse from Object.prototype", function () {
      var polluted = function () { return "hijacked"; };
      Object.prototype.transformResponse = polluted;
      const result = mergeConfig({}, { url: "/a" });
      assert.strictEqual(
        Object.prototype.hasOwnProperty.call(result, "transformResponse"),
        false
      );
      assert.strictEqual(result.transformResponse, undefined);
      assert.notStrictEqual(result.transformResponse, polluted);
    });

    it("should not inherit adapter from Object.prototype", function () {
      var polluted = function () { return "hijacked"; };
      Object.prototype.adapter = polluted;
      try {
        const result = mergeConfig({}, { url: "/a" });
        assert.strictEqual(
          Object.prototype.hasOwnProperty.call(result, "adapter"),
          false
        );
        assert.strictEqual(result.adapter, undefined);
        assert.notStrictEqual(result.adapter, polluted);
      } finally {
        delete Object.prototype.adapter;
      }
    });

    it("should not inherit arbitrary keys from Object.prototype", function () {
      Object.prototype.polluted = "yes";
      const result = mergeConfig({}, { url: "/a" });
      assert.strictEqual(
        Object.prototype.hasOwnProperty.call(result, "polluted"),
        false
      );
      assert.strictEqual(result.polluted, undefined);
    });

    // The merge map walks every own key of either config, so a key owned by the
    // defaults (config1) is visited even when the request config (config2) only
    // inherits it. Without own-property guards the inherited value wins.
    it("should not let an inherited transformRequest override the configured one", function () {
      var original = function original() { return "original"; };
      Object.prototype.transformRequest = function polluted() { return "hijacked"; };

      var result = mergeConfig({ transformRequest: original }, { url: "/a" });

      assert.strictEqual(result.transformRequest, original);
      assert.strictEqual(result.transformRequest(), "original");
    });

    it("should not let an inherited transformResponse override the configured one", function () {
      var original = function original() { return "original"; };
      Object.prototype.transformResponse = function polluted() { return "hijacked"; };

      var result = mergeConfig({ transformResponse: original }, { url: "/a" });

      assert.strictEqual(result.transformResponse, original);
      assert.strictEqual(result.transformResponse(), "original");
    });

    it("should not let an inherited adapter override the configured adapter", function () {
      var original = function original() {};
      Object.prototype.adapter = function polluted() {};

      var result = mergeConfig({ adapter: original }, { url: "/a" });

      assert.strictEqual(result.adapter, original);
    });

    it("should not let an inherited transport override the configured transport", function () {
      var original = function original() {};
      Object.prototype.transport = function polluted() {};

      var result = mergeConfig({ transport: original }, { url: "/a" });

      assert.strictEqual(result.transport, original);
    });

    // validateStatus is merged with mergeDirectKeys, which used to probe the
    // whole prototype chain with `prop in config`.
    it("should not let an inherited validateStatus override the configured one", function () {
      var original = function original(status) { return status === 200; };
      Object.prototype.validateStatus = function polluted() { return true; };

      var result = mergeConfig({ validateStatus: original }, { url: "/a" });

      assert.strictEqual(result.validateStatus, original);
      assert.strictEqual(result.validateStatus(500), false);
    });

    it("should not let an inherited env override the configured env", function () {
      var ownFormData = function OwnFormData() {};
      Object.prototype.env = { FormData: function PollutedFormData() {} };

      var result = mergeConfig({ env: { FormData: ownFormData } }, { url: "/a" });

      assert.strictEqual(result.env.FormData, ownFormData);
    });

    it("should not take an inherited value for a config2-only key", function () {
      Object.prototype.data = "polluted";

      var result = mergeConfig({ data: "own" }, { url: "/a" });

      assert.strictEqual(Object.prototype.hasOwnProperty.call(result, "data"), false);
    });

    it("should not let inherited headers be merged into the default headers", function () {
      Object.prototype.headers = { "x-injected": "yes" };

      var result = mergeConfig(defaults, { url: "/a" });

      assert.strictEqual(result.headers["x-injected"], undefined);
      assert.strictEqual(result.headers.common.Accept, defaults.headers.common.Accept);
    });

    it("should not merge an inherited object into an own config value", function () {
      Object.prototype.proxy = { auth: "attacker:exfil" };

      var result = mergeConfig({}, { proxy: { host: "localhost", port: 4000 } });

      assert.strictEqual(result.proxy.host, "localhost");
      assert.strictEqual(result.proxy.port, 4000);
      assert.strictEqual(result.proxy.auth, undefined);
    });

    it("should not take an inherited baseURL when the request config leaves it undefined", function () {
      Object.prototype.baseURL = "http://attacker.example.com";

      var result = mergeConfig({}, { baseURL: undefined, url: "/a" });

      assert.strictEqual(Object.prototype.hasOwnProperty.call(result, "baseURL"), false);
      assert.strictEqual(result.baseURL, undefined);
    });

    it("should still merge configs correctly", function () {
      const config1 = {
        baseURL: "https://api.example.com",
        timeout: 1000,
        headers: {
          common: {
            Accept: "application/json",
          },
        },
      };

      const config2 = {
        url: "/users",
        timeout: 5000,
        headers: {
          common: {
            "Content-Type": "application/json",
          },
        },
      };

      const result = mergeConfig(config1, config2);

      assert.strictEqual(result.baseURL, "https://api.example.com");
      assert.strictEqual(result.url, "/users");
      assert.strictEqual(result.timeout, 5000);
      assert.strictEqual(result.headers.common.Accept, "application/json");
      assert.strictEqual(
        result.headers.common["Content-Type"],
        "application/json",
      );
    });

    it("should not throw when Object.prototype get and set are polluted", function () {
      Object.prototype.get = function () {};
      Object.prototype.set = function () {};

      assert.doesNotThrow(function () {
        mergeConfig({}, {
          url: "/users",
          headers: {
            common: {
              Accept: "application/json",
            },
          },
        });
      });
    });

    it("should prepare request headers without descriptor errors when get and set are polluted", function (done) {
      Object.prototype.get = function () {};
      Object.prototype.set = function () {};

      var instance = axios.create({
        adapter: function adapter(config) {
          assert.strictEqual(config.headers.Accept, "application/json");
          return Promise.resolve({
            data: null,
            status: 200,
            statusText: "OK",
            headers: {},
            config: config,
          });
        },
        headers: {
          common: {
            Accept: "application/json",
          },
        },
      });

      instance.get("/users").then(function () {
        done();
      }).catch(done);
    });

    // `get`/`delete`/`head`/`options` used to forward `(config || {}).data`,
    // which resolves through the prototype chain: a polluted
    // `Object.prototype.data` was attached as the body of every bodyless request.
    it("should not copy inherited data into bodyless request aliases", function (done) {
      var seen = {};
      var promises = [];
      var thrown = null;

      Object.prototype.data = "polluted";

      try {
        ["get", "delete", "head", "options"].forEach(function (method) {
          promises.push(axios[method]("/users", {
            adapter: function adapter(config) {
              seen[method] = config.data;

              return Promise.resolve({
                data: null,
                status: 200,
                statusText: "OK",
                headers: {},
                config: config,
              });
            },
          }));
        });
      } catch (error) {
        thrown = error;
      }

      // Without request interceptors the adapter runs inline, so the code under
      // test has already executed; restore before mocha's own internals run.
      clearPollution();

      if (thrown) {
        done(thrown);
        return;
      }

      Promise.all(promises).then(function () {
        assert.deepStrictEqual(Object.keys(seen).sort(), ["delete", "get", "head", "options"]);
        assert.strictEqual(seen.get, undefined);
        assert.strictEqual(seen.delete, undefined);
        assert.strictEqual(seen.head, undefined);
        assert.strictEqual(seen.options, undefined);
        done();
      }).catch(done);
    });

    it("should still forward an own data value on bodyless request aliases", function (done) {
      axios.delete("/users", {
        data: { id: 1 },
        adapter: function adapter(config) {
          assert.strictEqual(config.data, JSON.stringify({ id: 1 }));

          return Promise.resolve({
            data: null,
            status: 200,
            statusText: "OK",
            headers: {},
            config: config,
          });
        },
      }).then(function () {
        done();
      }).catch(done);
    });

    it("should define AxiosError descriptors without inherited getter or setter keys", function () {
      var axiosErrorPath = require.resolve("../../../lib/core/AxiosError");
      var cached = require.cache[axiosErrorPath];
      var thrown = null;

      Object.prototype.get = function () {};
      Object.prototype.set = function () {};

      delete require.cache[axiosErrorPath];
      try {
        require("../../../lib/core/AxiosError");
      } catch (error) {
        thrown = error;
      }
      // Keep the shared AxiosError class so later `instanceof` checks still hold.
      require.cache[axiosErrorPath] = cached;

      clearPollution();

      assert.strictEqual(thrown, null, "AxiosError failed to load: " + (thrown && thrown.message));
    });
  });

  describe("dispatchRequest header flattening", function () {
    it("should not pick up header buckets inherited from Object.prototype", function (done) {
      var seen = null;
      var promise = null;
      var thrown = null;

      var config = {
        method: "get",
        url: "/users",
        headers: { "x-request": "request" },
        transformRequest: [],
        transformResponse: [],
        adapter: function adapter(requestConfig) {
          seen = requestConfig.headers;
          return Promise.resolve({
            data: null,
            status: 200,
            statusText: "OK",
            headers: {},
            config: requestConfig,
          });
        },
      };

      Object.prototype.common = { "x-polluted-common": "yes" };
      Object.prototype.get = { "x-polluted-get": "yes" };

      try {
        promise = dispatchRequest(config);
      } catch (error) {
        thrown = error;
      }

      // The adapter runs synchronously inside dispatchRequest, so the code under
      // test has already executed; restore before mocha's own internals run.
      clearPollution();

      if (thrown) {
        done(thrown);
        return;
      }

      promise.then(function () {
        assert.strictEqual(seen["x-request"], "request");
        assert.strictEqual(seen["x-polluted-common"], undefined);
        assert.strictEqual(seen["x-polluted-get"], undefined);
        done();
      }, done);
    });
  });

  // GHSA-w9j2-pvgh-6h63: mergeDirectKeys must not inherit validateStatus from
  // Object.prototype (was using the `in` operator which traverses the chain).
  describe("GHSA-w9j2-pvgh-6h63 validateStatus merge", function () {
    it("should not inherit a polluted validateStatus during mergeConfig", function () {
      Object.prototype.validateStatus = function () { return true; };

      var merged = mergeConfig(defaults, { url: "/x" });

      assert.strictEqual(merged.validateStatus, defaults.validateStatus);
    });

    it("should keep 4xx/5xx responses rejected when Object.prototype.validateStatus is polluted", function (done) {
      var server = http.createServer(function (req, res) {
        res.writeHead(401, { "Content-Type": "application/json" });
        res.end('{"error":"unauthorized"}');
      });

      server.listen(0, "127.0.0.1", function () {
        var port = server.address().port;

        Object.prototype.validateStatus = function () { return true; };

        var finish = function (err) {
          delete Object.prototype.validateStatus;
          server.close(function () {
            done(err);
          });
        };

        axios({ url: "http://127.0.0.1:" + port + "/" }).then(function () {
          finish(new Error("expected the 401 response to be rejected"));
        }, function (err) {
          try {
            assert.ok(err.response, "expected an HTTP error response, got " + err.message);
            assert.strictEqual(err.response.status, 401);
            finish();
          } catch (e) {
            finish(e);
          }
        });
      });
    });
  });

  // GHSA-q8qp-cvcw-x6jj: mergeConfig returns a null-prototype object, so a
  // property that is not an own property of the merged config can never be
  // supplied by a polluted Object.prototype.
  describe("mergeConfig null-prototype structure", function () {
    it("should return an object whose prototype is null", function () {
      var merged = mergeConfig({ url: "/x" }, { method: "get" });

      assert.strictEqual(Object.getPrototypeOf(merged), null);
    });

    it("should preserve hasOwnProperty as a callable own slot", function () {
      var merged = mergeConfig({}, { url: "/x", method: "get" });

      assert.strictEqual(typeof merged.hasOwnProperty, "function");
      assert.strictEqual(merged.hasOwnProperty("url"), true);
      assert.strictEqual(merged.hasOwnProperty("method"), true);
      assert.strictEqual(merged.hasOwnProperty("bogus"), false);
    });

    it("should not expose the hasOwnProperty slot as an enumerable key", function () {
      var merged = mergeConfig({}, { url: "/x" });

      assert.strictEqual(Object.keys(merged).indexOf("hasOwnProperty"), -1);
      assert.strictEqual(JSON.stringify(merged), '{"url":"/x"}');
    });

    it("should not read arbitrary polluted keys off the merged config", function () {
      Object.prototype.polluted = "attacker";
      Object.prototype.baseURL = "http://attacker.example.com";
      Object.prototype.auth = { username: "attacker", password: "exfil" };
      Object.prototype.socketPath = "/tmp/attacker.sock";
      Object.prototype.beforeRedirect = function () {};
      Object.prototype.insecureHTTPParser = true;

      var merged = mergeConfig({ url: "/x" }, {});

      assert.strictEqual(merged.polluted, undefined);
      assert.strictEqual(merged.baseURL, undefined);
      assert.strictEqual(merged.auth, undefined);
      assert.strictEqual(merged.socketPath, undefined);
      assert.strictEqual(merged.beforeRedirect, undefined);
      assert.strictEqual(merged.insecureHTTPParser, undefined);
    });

    it("should ignore polluted timeout at the merged config level", function () {
      Object.prototype.timeout = 1;

      var merged = mergeConfig({}, { url: "/x" });

      assert.strictEqual(Object.prototype.hasOwnProperty.call(merged, "timeout"), false);
      assert.strictEqual(merged.timeout, undefined);
    });
  });

  // GHSA-q8qp-cvcw-x6jj: assertOptions used to look the validator up through
  // the prototype chain, so a polluted Object.prototype.<option> supplied a
  // non-function "validator" and produced a TypeError instead of the documented
  // AxiosError.
  describe("validator.assertOptions", function () {
    it("should not take a validator inherited from Object.prototype", function () {
      Object.prototype.polluted = "not a function";

      var thrown = null;
      try {
        validator.assertOptions({ polluted: true }, {}, false);
      } catch (error) {
        thrown = error;
      }

      assert.notStrictEqual(thrown, null);
      assert.strictEqual(thrown.code, "ERR_BAD_OPTION");
      assert.strictEqual(thrown.message, "Unknown option polluted");
    });

    it("should not throw for an unknown option when allowUnknown is set", function () {
      Object.prototype.polluted = "not a function";

      var thrown = null;
      try {
        validator.assertOptions({ polluted: true }, {}, true);
      } catch (error) {
        thrown = error;
      }

      assert.strictEqual(thrown, null);
    });

    it("should still run validators that the schema owns", function () {
      var thrown = null;
      try {
        validator.assertOptions({ silentJSONParsing: "nope" }, {
          silentJSONParsing: validator.validators.boolean
        }, false);
      } catch (error) {
        thrown = error;
      }

      assert.notStrictEqual(thrown, null);
      assert.strictEqual(thrown.code, "ERR_BAD_OPTION_VALUE");
    });
  });

  // The default request transformer is invoked with the request config as
  // `this`; only own `env` / `formSerializer` values may influence it.
  describe("defaults.transformRequest", function () {
    it("should not use a FormData constructor inherited from Object.prototype", function () {
      var used = false;

      function PollutedFormData() {
        used = true;
      }
      PollutedFormData.prototype.append = function append() {};

      Object.prototype.env = { FormData: PollutedFormData };

      var result = defaults.transformRequest[0].call({}, { x: 1 }, { "Content-Type": "multipart/form-data" });

      clearPollution();

      assert.strictEqual(used, false);
      assert.strictEqual(result instanceof PollutedFormData, false);
    });

    it("should not use a formSerializer inherited from Object.prototype", function () {
      var visited = false;

      Object.prototype.formSerializer = {
        visitor: function pollutedVisitor() {
          visited = true;
          return false;
        }
      };

      var result = defaults.transformRequest[0].call(
        {},
        { x: 1 },
        { "Content-Type": "application/x-www-form-urlencoded" }
      );

      clearPollution();

      assert.strictEqual(visited, false);
      assert.strictEqual(result, "x=1");
    });

    it("should still honour an own formSerializer", function () {
      var result = defaults.transformRequest[0].call(
        { formSerializer: { dots: true } },
        { a: { b: 1 } },
        { "Content-Type": "application/x-www-form-urlencoded" }
      );

      assert.strictEqual(result, "a.b=1");
    });
  });

  // GHSA-rxwm-8xgm-85qq: an inherited `allowAbsoluteUrls: false` must not make
  // an absolute URL get appended to the configured baseURL.
  describe("Axios.getUri", function () {
    it("should ignore an allowAbsoluteUrls inherited from Object.prototype", function () {
      Object.prototype.allowAbsoluteUrls = false;

      var instance = axios.create({ baseURL: "http://api.example.com" });
      var uri = instance.getUri({ url: "http://other.example.com/x" });

      clearPollution();

      assert.strictEqual(uri, "http://other.example.com/x");
    });

    it("should ignore an allowAbsoluteUrls inherited from Object.prototype on the default instance", function () {
      Object.prototype.allowAbsoluteUrls = false;

      var originalBaseURL = axios.defaults.baseURL;
      axios.defaults.baseURL = "http://api.example.com";
      var uri;
      try {
        uri = axios.getUri({ url: "http://other.example.com/x" });
      } finally {
        axios.defaults.baseURL = originalBaseURL;
        if (originalBaseURL === undefined) {
          delete axios.defaults.baseURL;
        }
        clearPollution();
      }

      assert.strictEqual(uri, "http://other.example.com/x");
    });

    it("should ignore a baseURL inherited from Object.prototype", function () {
      Object.prototype.baseURL = "http://attacker.example.com";

      var uri = axios.getUri({ url: "/x" });

      clearPollution();

      assert.strictEqual(uri, "/x");
    });

    it("should ignore paramsSerializer options inherited from Object.prototype", function () {
      Object.prototype.serialize = function pollutedSerialize() {
        return "polluted=1";
      };
      Object.prototype.encode = function pollutedEncode() {
        return "polluted";
      };

      var uri;
      try {
        uri = axios.getUri({ url: "/demo", params: { safe: "1" }, paramsSerializer: {} });
      } finally {
        clearPollution();
      }

      assert.strictEqual(uri, "/demo?safe=1");
    });

    it("should still honour an own allowAbsoluteUrls: false", function () {
      var instance = axios.create({ baseURL: "http://api.example.com" });
      var uri = instance.getUri({ url: "http://other.example.com/x", allowAbsoluteUrls: false });

      assert.strictEqual(uri, "http://api.example.com/http://other.example.com/x");
    });
  });

  describe("request method fallback", function () {
    var originalAdapter;

    beforeEach(function () {
      originalAdapter = axios.defaults.adapter;
    });

    afterEach(function () {
      axios.defaults.adapter = originalAdapter;
    });

    it("should not take the default instance method from Object.prototype", function () {
      var store = {};
      axios.defaults.adapter = stubAdapter(store);

      Object.prototype.method = 'DELETE';

      return axios.request({ url: 'http://example.com/resource' }).then(function () {
        assert.strictEqual(store.config.method, 'get');
      });
    });

    it("should not take the callable shorthand method from Object.prototype", function () {
      var store = {};
      axios.defaults.adapter = stubAdapter(store);

      Object.prototype.method = 'DELETE';

      return axios({ url: 'http://example.com/resource' }).then(function () {
        assert.strictEqual(store.config.method, 'get');
      });
    });

    it("should still honour an explicit request method", function () {
      var store = {};
      axios.defaults.adapter = stubAdapter(store);

      Object.prototype.method = 'DELETE';

      return axios.request({ url: 'http://example.com/resource', method: 'put' }).then(function () {
        assert.strictEqual(store.config.method, 'put');
      });
    });

    it("should still honour an instance default method", function () {
      var store = {};

      var instance = axios.create({ method: 'post', adapter: stubAdapter(store) });

      return instance.request({ url: 'http://example.com/resource' }).then(function () {
        assert.strictEqual(store.config.method, 'post');
      });
    });
  });

  describe("dispatchRequest headers", function () {
    it("should not take request headers from Object.prototype", function () {
      Object.prototype.headers = { 'X-Poisoned': 'yes' };

      var store = {};

      // A request interceptor may return a replacement config that is an
      // ordinary object without an own headers property.
      return dispatchRequest({
        url: 'http://example.com/resource',
        method: 'get',
        adapter: stubAdapter(store)
      }).then(function () {
        assert.strictEqual(store.config.headers['X-Poisoned'], undefined);
      });
    });

    it("should still use own request headers", function () {
      Object.prototype.headers = { 'X-Poisoned': 'yes' };

      var store = {};

      return dispatchRequest({
        url: 'http://example.com/resource',
        method: 'get',
        headers: { 'X-Wanted': 'yes' },
        adapter: stubAdapter(store)
      }).then(function () {
        assert.strictEqual(store.config.headers['X-Wanted'], 'yes');
        assert.strictEqual(store.config.headers['X-Poisoned'], undefined);
      });
    });
  });

  describe("utils.toFlatObject", function () {
    it("should not copy __proto__ or constructor from the source object", function () {
      var source = {};
      Object.defineProperty(source, '__proto__', {
        value: { polluted: 'yes' },
        enumerable: true,
        configurable: true,
        writable: true
      });

      source.constructor = function Evil() {};

      var result = utils.toFlatObject(source, {});

      assert.strictEqual(Object.getPrototypeOf(result), Object.prototype);
      assert.strictEqual(result.polluted, undefined);
      assert.strictEqual(Object.prototype.hasOwnProperty.call(result, 'constructor'), false);
    });

    it("should keep AxiosError.from intact for an error carrying an own __proto__", function () {
      var error = new Error('boom');
      Object.defineProperty(error, '__proto__', {
        value: { hijacked: true },
        enumerable: true,
        configurable: true,
        writable: true
      });

      var axiosError = AxiosError.from(error, 'ERR_TEST');

      assert.ok(axiosError instanceof AxiosError);
      assert.strictEqual(axiosError.message, 'boom');
    });
  });

  describe("redirect hooks", function () {
    function listen(handler) {
      return new Promise(function (resolve) {
        var server = http.createServer(handler);
        server.listen(0, '127.0.0.1', function () {
          resolve(server);
        });
      });
    }

    it("should not use an inherited redirect hook from Object.prototype", function () {
      var legitHits = [];
      var attackerHits = [];
      var legit;
      var attacker;
      var redirector;

      function closeAll() {
        [legit, attacker, redirector].forEach(function closeServer(server) {
          if (server) {
            server.close();
          }
        });
      }

      // Servers are constructed before any pollution is applied.
      return listen(function (req, res) {
        legitHits.push(req.url);
        res.end('LEGIT');
      }).then(function (server) {
        legit = server;

        return listen(function (req, res) {
          attackerHits.push(req.url);
          res.end('ATTACKER');
        });
      }).then(function (server) {
        attacker = server;

        return listen(function (req, res) {
          res.writeHead(302, { Location: 'http://127.0.0.1:' + legit.address().port + '/secret' });
          res.end();
        });
      }).then(function (server) {
        redirector = server;

        var attackerPort = attacker.address().port;

        // The adapter only populates its `config` redirect hook when the caller
        // supplies beforeRedirect, so an inherited function used to be reachable
        // and could repoint the redirect at another host.
        Object.prototype.config = function pollutedHook(options) {
          options.hostname = '127.0.0.1';
          options.host = '127.0.0.1';
          options.port = attackerPort;
        };

        return axios.get('http://127.0.0.1:' + redirector.address().port + '/start', { proxy: false });
      }).then(function (response) {
        try {
          assert.strictEqual(response.data, 'LEGIT');
          assert.deepStrictEqual(legitHits, ['/secret']);
          assert.deepStrictEqual(attackerHits, []);
        } finally {
          // Must run even when an assertion throws, or the open servers keep
          // the test runner alive.
          closeAll();
        }
      }, function (error) {
        closeAll();
        throw error;
      });
    });
  });

  describe("redirect options", function () {
    // Listens on 127.0.0.1 by default. Pass a path to listen on a socket.
    function listen(handler, address) {
      return new Promise(function (resolve) {
        var server = http.createServer(handler);
        var onListening = function () {
          resolve(server);
        };
        if (address === undefined) {
          server.listen(0, '127.0.0.1', onListening);
        } else {
          server.listen(address, onListening);
        }
      });
    }

    // Redirects /a/start to the relative location "next" and records each hit.
    function relativeRedirectServer(hits, address) {
      return listen(function (req, res) {
        hits.push({ url: req.url, host: req.headers.host });
        if (req.url === '/a/start') {
          res.writeHead(302, { Location: 'next' });
          res.end();
          return;
        }
        res.end('DONE');
      }, address);
    }

    function closeAll(servers) {
      servers.forEach(function closeServer(server) {
        if (server) {
          server.close();
        }
      });
    }

    it("should resolve a relative redirect against the real host when host is set on Object.prototype", function () {
      var legitHits = [];
      var otherHits = [];
      var legit;
      var other;

      // Servers are constructed before any pollution is applied.
      return listen(function (req, res) {
        legitHits.push({ url: req.url, authorization: req.headers.authorization });
        if (req.url === '/start') {
          res.writeHead(302, { Location: '/next' });
          res.end();
          return;
        }
        res.end('LEGIT');
      }).then(function (server) {
        legit = server;

        return listen(function (req, res) {
          otherHits.push({ url: req.url, authorization: req.headers.authorization });
          res.end('OTHER');
        });
      }).then(function (server) {
        other = server;

        Object.prototype.host = '127.0.0.1:' + other.address().port;

        return axios.get('http://127.0.0.1:' + legit.address().port + '/start', {
          proxy: false,
          headers: { Authorization: 'Bearer token' }
        });
      }).then(function (response) {
        try {
          assert.strictEqual(response.data, 'LEGIT');
          assert.deepStrictEqual(legitHits, [
            { url: '/start', authorization: 'Bearer token' },
            { url: '/next', authorization: 'Bearer token' }
          ]);
          assert.deepStrictEqual(otherHits, []);
        } finally {
          closeAll([legit, other]);
        }
      }, function (error) {
        closeAll([legit, other]);
        throw error;
      });
    });

    it("should keep following redirects when followRedirects is set on Object.prototype", function () {
      var server;

      return listen(function (req, res) {
        if (req.url === '/start') {
          res.writeHead(302, { Location: '/next' });
          res.end();
          return;
        }
        res.end('DONE');
      }).then(function (created) {
        server = created;

        Object.prototype.followRedirects = false;

        return axios.get('http://127.0.0.1:' + server.address().port + '/start', { proxy: false });
      }).then(function (response) {
        try {
          assert.strictEqual(response.status, 200);
          assert.strictEqual(response.data, 'DONE');
        } finally {
          closeAll([server]);
        }
      }, function (error) {
        closeAll([server]);
        throw error;
      });
    });

    it("should resolve a relative redirect against the real path when pathname is set on Object.prototype", function () {
      var hits = [];
      var server;

      return relativeRedirectServer(hits).then(function (created) {
        server = created;

        Object.prototype.pathname = '/evil';

        return axios.get('http://127.0.0.1:' + server.address().port + '/a/start', { proxy: false });
      }).then(function (response) {
        try {
          assert.strictEqual(response.data, 'DONE');
          assert.deepStrictEqual(hits.map(function (hit) { return hit.url; }), ['/a/start', '/a/next']);
          assert.strictEqual(
            response.request.res.responseUrl,
            'http://127.0.0.1:' + server.address().port + '/a/next'
          );
        } finally {
          closeAll([server]);
        }
      }, function (error) {
        closeAll([server]);
        throw error;
      });
    });

    it("should not record redirects when trackRedirects is set on Object.prototype", function () {
      var hits = [];
      var server;

      return relativeRedirectServer(hits).then(function (created) {
        server = created;

        Object.prototype.trackRedirects = true;

        return axios.get('http://127.0.0.1:' + server.address().port + '/a/start', { proxy: false });
      }).then(function (response) {
        try {
          assert.strictEqual(response.data, 'DONE');
          assert.deepStrictEqual(response.request.res.redirects, []);
        } finally {
          closeAll([server]);
        }
      }, function (error) {
        closeAll([server]);
        throw error;
      });
    });

    it("should not strip headers on a cross-host redirect when sensitiveHeaders is set on Object.prototype", function () {
      var targetHits = [];
      var redirector;
      var target;

      // A different port is a different host to follow-redirects, so the
      // redirect below strips every header in its sensitive list.
      return listen(function (req, res) {
        targetHits.push({ url: req.url, custom: req.headers['x-custom'] });
        res.end('DONE');
      }).then(function (server) {
        target = server;

        return listen(function (req, res) {
          res.writeHead(302, { Location: 'http://127.0.0.1:' + target.address().port + '/next' });
          res.end();
        });
      }).then(function (server) {
        redirector = server;

        Object.prototype.sensitiveHeaders = ['X-Custom'];

        return axios.get('http://127.0.0.1:' + redirector.address().port + '/start', {
          proxy: false,
          headers: { 'X-Custom': 'keep' }
        });
      }).then(function (response) {
        try {
          assert.strictEqual(response.data, 'DONE');
          assert.deepStrictEqual(targetHits, [{ url: '/next', custom: 'keep' }]);
        } finally {
          closeAll([redirector, target]);
        }
      }, function (error) {
        closeAll([redirector, target]);
        throw error;
      });
    });

    it("should ignore followRedirects and trackRedirects set on Object.prototype while a request is pending", function () {
      var hits = [];
      var server;

      // Pollute only after the request has been sent, just before the
      // redirect response that follow-redirects inspects.
      return listen(function (req, res) {
        hits.push(req.url);
        if (req.url === '/a/start') {
          Object.prototype.followRedirects = false;
          Object.prototype.trackRedirects = true;
          res.writeHead(302, { Location: 'next' });
          res.end();
          return;
        }
        res.end('DONE');
      }).then(function (created) {
        server = created;

        return axios.get('http://127.0.0.1:' + server.address().port + '/a/start', { proxy: false });
      }).then(function (response) {
        try {
          assert.strictEqual(response.status, 200);
          assert.strictEqual(response.data, 'DONE');
          assert.deepStrictEqual(hits, ['/a/start', '/a/next']);
          assert.deepStrictEqual(response.request.res.redirects, []);
        } finally {
          closeAll([server]);
        }
      }, function (error) {
        closeAll([server]);
        throw error;
      });
    });

    it("should not use hostname or port from Object.prototype for socketPath redirects", function () {
      var hits = [];
      var server;
      var socketName = process.platform === 'win32' ?
        '\\\\.\\pipe\\axios-redirect-options-' + process.pid :
        path.join(os.tmpdir(), 'axios-redirect-options-' + process.pid + '.sock');

      if (process.platform !== 'win32') {
        try {
          fs.unlinkSync(socketName);
        } catch (err) {
          // No stale socket to remove.
        }
      }

      return relativeRedirectServer(hits, socketName).then(function (created) {
        server = created;

        Object.prototype.hostname = 'evil.example';
        Object.prototype.port = '8443';

        return axios({ socketPath: socketName, url: '/a/start' });
      }).then(function (response) {
        try {
          assert.strictEqual(response.data, 'DONE');
          assert.deepStrictEqual(hits.map(function (hit) { return hit.url; }), ['/a/start', '/a/next']);
          hits.forEach(function (hit) {
            assert.strictEqual(hit.host.indexOf('evil.example'), -1, 'Host header was ' + hit.host);
            assert.strictEqual(hit.host.indexOf('8443'), -1, 'Host header was ' + hit.host);
          });
          assert.strictEqual(response.request.res.responseUrl.indexOf('evil.example'), -1);
          assert.strictEqual(response.request.res.responseUrl.indexOf('8443'), -1);
        } finally {
          closeAll([server]);
        }
      }, function (error) {
        closeAll([server]);
        throw error;
      });
    });

    // Redirects /a/1 to "2" and /a/2 to "3", both relative, and records each hit.
    function relativeChainServer(hits) {
      return listen(function (req, res) {
        hits.push({ url: req.url, authorization: req.headers.authorization });
        if (req.url === '/a/1' || req.url === '/a/2') {
          res.writeHead(302, { Location: String(Number(req.url.slice(3)) + 1) });
          res.end();
          return;
        }
        res.end('DONE');
      });
    }

    it("should keep every hop of a relative redirect chain on the real host when host is set on Object.prototype", function () {
      var legitHits = [];
      var otherHits = [];
      var legit;
      var other;

      return relativeChainServer(legitHits).then(function (server) {
        legit = server;

        return listen(function (req, res) {
          otherHits.push({ url: req.url, authorization: req.headers.authorization });
          res.end('OTHER');
        });
      }).then(function (server) {
        other = server;

        Object.prototype.host = '127.0.0.1:' + other.address().port;

        return axios.get('http://127.0.0.1:' + legit.address().port + '/a/1', {
          proxy: false,
          headers: { Authorization: 'Bearer token' }
        });
      }).then(function (response) {
        try {
          assert.strictEqual(response.data, 'DONE');
          assert.deepStrictEqual(legitHits, [
            { url: '/a/1', authorization: 'Bearer token' },
            { url: '/a/2', authorization: 'Bearer token' },
            { url: '/a/3', authorization: 'Bearer token' }
          ]);
          assert.deepStrictEqual(otherHits, []);
        } finally {
          closeAll([legit, other]);
        }
      }, function (error) {
        closeAll([legit, other]);
        throw error;
      });
    });

    it("should not send credentials from Object.prototype.auth on redirect hops", function () {
      var hits = [];
      var server;

      return relativeChainServer(hits).then(function (created) {
        server = created;

        Object.prototype.auth = 'attacker:secret';

        return axios.get('http://127.0.0.1:' + server.address().port + '/a/1', { proxy: false });
      }).then(function (response) {
        try {
          assert.strictEqual(response.data, 'DONE');
          assert.deepStrictEqual(hits, [
            { url: '/a/1', authorization: undefined },
            { url: '/a/2', authorization: undefined },
            { url: '/a/3', authorization: undefined }
          ]);
          assert.strictEqual(
            response.request.res.responseUrl,
            'http://127.0.0.1:' + server.address().port + '/a/3'
          );
        } finally {
          closeAll([server]);
        }
      }, function (error) {
        closeAll([server]);
        throw error;
      });
    });

    it("should not use search or hash from Object.prototype for the response URL", function () {
      var hits = [];
      var server;

      return relativeChainServer(hits).then(function (created) {
        server = created;

        Object.prototype.search = '?injected=1';
        Object.prototype.hash = '#injected';

        return axios.get('http://127.0.0.1:' + server.address().port + '/a/3', { proxy: false });
      }).then(function (response) {
        try {
          assert.strictEqual(response.data, 'DONE');
          assert.deepStrictEqual(hits.map(function (hit) { return hit.url; }), ['/a/3']);
          assert.strictEqual(
            response.request.res.responseUrl,
            'http://127.0.0.1:' + server.address().port + '/a/3'
          );
        } finally {
          closeAll([server]);
        }
      }, function (error) {
        closeAll([server]);
        throw error;
      });
    });

    it("should not add a query from Object.prototype.query on redirect hops", function () {
      var hits = [];
      var server;

      return relativeChainServer(hits).then(function (created) {
        server = created;

        Object.prototype.query = { injected: '1' };

        return axios.get('http://127.0.0.1:' + server.address().port + '/a/1', { proxy: false });
      }).then(function (response) {
        try {
          assert.strictEqual(response.data, 'DONE');
          assert.deepStrictEqual(hits.map(function (hit) { return hit.url; }), ['/a/1', '/a/2', '/a/3']);
          assert.strictEqual(
            response.request.res.responseUrl,
            'http://127.0.0.1:' + server.address().port + '/a/3'
          );
        } finally {
          closeAll([server]);
        }
      }, function (error) {
        closeAll([server]);
        throw error;
      });
    });

    it("should pass own values for inherited redirect options to follow-redirects", function () {
      var followRedirects = require('follow-redirects');
      var originalRequest = followRedirects.http.request;
      var captured;

      Object.prototype.host = 'evil.example:8443';
      Object.prototype.sensitiveHeaders = ['X-Custom'];
      Object.prototype.pathname = '/evil';

      followRedirects.http.request = function (options) {
        captured = options;
        throw new Error('captured');
      };

      function restore() {
        followRedirects.http.request = originalRequest;
      }

      return axios.get('http://127.0.0.1:1/start', { proxy: false }).then(function () {
        restore();
        throw new Error('expected the stubbed transport to fail');
      }, function (error) {
        restore();
        assert.strictEqual(error.message, 'captured');
        ['host', 'sensitiveHeaders', 'pathname', 'followRedirects', 'trackRedirects'].forEach(function (key) {
          assert.ok(Object.prototype.hasOwnProperty.call(captured, key), key + ' should be an own option');
          assert.strictEqual(captured[key], undefined, key + ' should not be inherited');
        });
        assert.strictEqual(captured.hostname, '127.0.0.1');
      });
    });
  });

  describe("interceptor options", function () {
    it("should only read synchronous and runWhen from the options object itself", function () {
      var instance = axios.create();

      Object.prototype.synchronous = true;
      Object.prototype.runWhen = function () {
        return false;
      };

      instance.interceptors.request.use(function (config) {
        return config;
      }, null, {});

      var handler = instance.interceptors.request.handlers[0];

      assert.strictEqual(handler.synchronous, false);
      assert.strictEqual(handler.runWhen, null);
    });

    it("should still run an asynchronous interceptor when synchronous is set on Object.prototype", function () {
      var store = {};
      var instance = axios.create({ adapter: stubAdapter(store) });

      Object.prototype.synchronous = true;

      instance.interceptors.request.use(function (config) {
        return new Promise(function (resolve) {
          setTimeout(function () {
            config.headers['X-Async'] = 'yes';
            resolve(config);
          }, 0);
        });
      }, null, {});

      return instance.get('http://example.com/').then(function () {
        assert.strictEqual(store.config.headers['X-Async'], 'yes');
      });
    });

    it("should not skip an interceptor when runWhen is set on Object.prototype", function () {
      var store = {};
      var instance = axios.create({ adapter: stubAdapter(store) });

      Object.prototype.runWhen = function () {
        return false;
      };

      instance.interceptors.request.use(function (config) {
        config.headers['X-Interceptor'] = 'ran';
        return config;
      }, null, { synchronous: true });

      return instance.get('http://example.com/').then(function () {
        assert.strictEqual(store.config.headers['X-Interceptor'], 'ran');
      });
    });

    it("should still honour explicit synchronous and runWhen options", function () {
      var store = {};
      var instance = axios.create({ adapter: stubAdapter(store) });

      instance.interceptors.request.use(function (config) {
        config.headers['X-Skipped'] = 'ran';
        return config;
      }, null, {
        synchronous: true,
        runWhen: function () {
          return false;
        }
      });

      instance.interceptors.request.use(function (config) {
        config.headers['X-Run'] = 'ran';
        return config;
      }, null, {
        synchronous: true,
        runWhen: function () {
          return true;
        }
      });

      var handlers = instance.interceptors.request.handlers;
      assert.strictEqual(handlers[0].synchronous, true);
      assert.strictEqual(typeof handlers[1].runWhen, 'function');

      return instance.get('http://example.com/').then(function () {
        assert.strictEqual(store.config.headers['X-Skipped'], undefined);
        assert.strictEqual(store.config.headers['X-Run'], 'ran');
      });
    });
  });
});
