const jwt = require("jsonwebtoken");
require("dotenv").config();

const secret = process.env.JWT_SECRET || "jwt-secret-key";
const COOKIE_NAME = process.env.AUTH_COOKIE_NAME || "token";

function authenticate(allowedRoles = []) {
	// allowedRoles: [] => any authenticated user, ['admin'] => only admin
	return (req, res, next) => {
		const header = req.headers.authorization || "";
		let token = header.startsWith("Bearer ") ? header.split(" ")[1] : null;
		if (!token && req.cookies) {
			token = req.cookies[COOKIE_NAME] || null;
		}
		if (!token) return res.status(401).json({ message: "Unauthorized" });
		try {
			const decoded = jwt.verify(token, secret);
			const userRole = (decoded.role || "user").toString().toLowerCase();
			req.user = {
				id: decoded.id || decoded._id,
				email: decoded.email,
				role: userRole
			}
			
			if (allowedRoles.length) {
				if (!allowedRoles.map(r => r.toLowerCase()).includes(userRole)){
					return res.status(403).json({ message: "Forbidden" });}
			}
			next();
		} catch (err) {
			return res.status(401).json({ message: "Invalid token" });
		}
	};
}

// Middleware to verify JWT token
const verifyToken = (req, res, next) => {
	const header = req.headers.authorization || "";
	let token = header.startsWith("Bearer ") ? header.split(" ")[1] : null;
	if (!token && req.cookies) {
		token = req.cookies[COOKIE_NAME] || null;
	}

	if (!token) {
		return res
			.status(401)
			.json({ message: "Access denied. No token provided." });
	}

	try {
		const decoded = jwt.verify(token, secret);
		const userRole = (decoded.role || "user").toString().toLowerCase(); // ✅ Tambah ini
		req.user = {
			id: decoded.id || decoded._id,
			email: decoded.email,
			role: userRole
		};
		next();
	} catch (err) {
		return res.status(401).json({ message: "Invalid token" });
	}
};

// Middleware to require admin role
const requireAdmin = (req, res, next) => {
	if (!req.user || req.user.role !== "admin") {
		return res
			.status(403)
			.json({ message: "Access denied. Admin role required." });
	}
	next();
};

module.exports = {
	authenticate,
	verifyToken,
	requireAdmin,
};