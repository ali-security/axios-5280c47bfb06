'use strict';

var assert = require('assert');
var FormData = require('form-data');
var toFormData = require('../../../lib/helpers/toFormData');
var AxiosError = require('../../../lib/core/AxiosError');

function buildDeep(depth) {
  var head = {};
  var cur = head;

  for (var i = 0; i < depth; i++) {
    cur.x = {};
    cur = cur.x;
  }

  return head;
}

function isDepthError(err) {
  return err instanceof AxiosError && err.code === AxiosError.ERR_FORM_DATA_DEPTH_EXCEEDED;
}

describe('helpers::toFormData depth limit', function () {
  it('should reject deeply nested payloads with ERR_FORM_DATA_DEPTH_EXCEEDED instead of overflowing the stack', function () {
    assert.throws(function () {
      toFormData(buildDeep(10000), new FormData());
    }, isDepthError);
  });

  it('should depth-check objects stringified by the meta token', function () {
    assert.throws(function () {
      toFormData({'evil{}': buildDeep(10000)}, new FormData());
    }, isDepthError);
  });

  it('should honour a lowered maxDepth for meta token values', function () {
    assert.throws(function () {
      toFormData({'obj{}': buildDeep(10)}, new FormData(), {maxDepth: 5});
    }, isDepthError);
  });

  it('should still stringify shallow meta token values', function () {
    var form = toFormData({'obj{}': {a: {b: 1}}}, new FormData(), {metaTokens: true});
    assert.ok(form instanceof FormData);
  });

  it('should accept payloads well under the depth cap', function () {
    var form = toFormData(buildDeep(50), new FormData());
    assert.ok(form instanceof FormData);
  });

  it('should allow deeper payloads when maxDepth is Infinity', function () {
    var form = toFormData(buildDeep(500), new FormData(), {maxDepth: Infinity});
    assert.ok(form instanceof FormData);
  });
});
