const jwt = require('jsonwebtoken');

exports.requireUser = (req, res, next) => {
  jwt.verify(req.headers.authorization, process.env.TOKEN_KEY, (err, user) => {
    if (err) return res.status(401).end();
    req.user = user;
    next();
  });
};
