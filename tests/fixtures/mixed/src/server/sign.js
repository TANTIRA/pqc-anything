const crypto = require('crypto');

function sign(alg, data) {
  return crypto.createSign(alg).update(data);
}

module.exports = { sign };
