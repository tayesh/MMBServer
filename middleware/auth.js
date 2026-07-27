const jwt = require('jsonwebtoken');
require('dotenv').config();

const jwtSecret = process.env.JWT_SECRET;

const verifyToken = (req, res, next) => {
  // Get token from cookies
  const token = req.cookies.jwt; // Assuming the cookie name is 'jwt'

  if (!token) {
    return res.status(401).json({ message: 'No token provided in cookies' });
  }

  try {
    const decoded = jwt.verify(token, jwtSecret);
    req.user = decoded; // Attach decoded user info to the request
    next(); // Proceed to the next middleware/route handler
  } catch (error) {
    return res.status(403).json({ message: 'Invalid or expired token' });
  }
};

module.exports = verifyToken;