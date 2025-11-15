const User = require("../models/User");
const bcrypt = require("bcrypt");
const passport = require("passport");
const asyncHandler = require("express-async-handler");
const { signToken } = require("../config/jwt");
const {
	generateOTP,
	sendOTPEmail,
	validateOTP,
	generateOTPExpiration,
} = require("../utils/otpService");

const SALT_ROUNDS = 10;
const isProd = process.env.NODE_ENV === "production";
const COOKIE_NAME = process.env.AUTH_COOKIE_NAME || "token";

function getCookieOptions() {
	const sevenDaysMs = 7 * 24 * 60 * 60 * 1000;
	return {
		httpOnly: true,
		secure: isProd,
		sameSite: isProd ? "none" : "lax",
		maxAge: sevenDaysMs,
		path: "/",
	};
}

// 1. User Registration
exports.register = asyncHandler(async (req, res) => {
	const { name, email, password } = req.body;
	if (!email || !password || !name)
		return res
			.status(400)
			.json({ message: "Nama, Email, & password wajib diisi" });

	const existing = await User.findOne({ email });
	if (existing)
		return res.status(400).json({ message: "Email sudah terdaftar" });

	const hash = await bcrypt.hash(password, SALT_ROUNDS);
	const otp = generateOTP();
	const otpExpiration = generateOTPExpiration();

	const user = await User.create({
		name,
		email,
		password: hash,
		role: "user",
		isVerified: false,
		otp,
		otpExpiration,
	});

	let demoOtpForFallback = null;
	if (process.env.NODE_ENV !== "production") {
		demoOtpForFallback = otp;
	} else {
		try {
			await sendOTPEmail(
				email,
				otp,
				"Verifikasi Email Pendaftaran - Perpustakaan Naratama"
			);
		} catch (err) {
			console.error("EMAIL GAGAL, pake fallback demoOtp:", err.message);
			demoOtpForFallback = otp;
		}
	}

	res.json({
		message: "Pendaftaran dimulai. Silakan cek email Anda untuk kode OTP.",
		email: user.email,
		requiresOTP: true,
		demoOtp: demoOtpForFallback,
	});
});

// 2. Verify Registration OTP
exports.verifyRegistrationOTP = asyncHandler(async (req, res) => {
	const { email, otp } = req.body;
	if (!email || !otp)
		return res.status(400).json({ message: "Email dan OTP wajib diisi" });

	const user = await User.findOne({ email });
	if (!user) return res.status(404).json({ message: "User tidak ditemukan" });

	if (user.isVerified)
		return res.status(400).json({ message: "User sudah terverifikasi" });

	const otpValidation = validateOTP(user.otp, user.otpExpiration, otp);
	if (!otpValidation.isValid)
		return res.status(400).json({ message: otpValidation.message });

	await User.findByIdAndUpdate(user._id, {
		isVerified: true,
		otp: undefined,
		otpExpiration: undefined,
	});

	const token = signToken({
		id: user._id,
		email: user.email,
		role: user.role,
		name: user.name,
	});

	res.cookie(COOKIE_NAME, token, getCookieOptions());

	res.json({
		message: "Registrasi berhasil. Anda sekarang login.",
		token,
		user: {
			id: user._id,
			email: user.email,
			role: user.role,
			name: user.name,
		},
	});
});

// 3. User Login
exports.login = asyncHandler(async (req, res) => {
	const { email, password } = req.body;
	if (!email || !password)
		return res
			.status(400)
			.json({ message: "Email & password wajib diisi" });

	const user = await User.findOne({ email });

	if (user && !user.password && user.googleId) {
		return res.status(400).json({
			message:
				"Akun ini terdaftar via Google. Silakan login menggunakan Google.",
		});
	}

	if (!user)
		return res.status(401).json({ message: "Kredensial tidak valid" });
	const ok = await bcrypt.compare(password, user.password);
	if (!ok)
		return res.status(401).json({ message: "Kredensial tidak valid" });

	if (!user.isVerified) {
		return res
			.status(403)
			.json({ message: "Akun belum terverifikasi." });
	}

	const otp = generateOTP();
	const otpExpiration = generateOTPExpiration();

	await User.findByIdAndUpdate(user._id, {
		otp,
		otpExpiration,
	});

	let demoOtpForFallback = null;
	if (process.env.NODE_ENV !== "production") {
		demoOtpForFallback = otp;
	} else {
		try {
			await sendOTPEmail(
				email,
				otp,
				"Kode Verifikasi Login - Perpustakaan Naratama"
			);
		} catch (err) {
			console.error("EMAIL GAGAL, pake fallback demoOtp:", err.message);
			demoOtpForFallback = otp;
		}
	}

	res.json({
		message: "Kredensial login terverifikasi.",
		email: user.email,
		requiresOTP: true,
		demoOtp: demoOtpForFallback,
	});
});

// 4. Verify Login OTP
exports.verifyLoginOTP = asyncHandler(async (req, res) => {
	const { email, otp } = req.body;
	if (!email || !otp)
		return res.status(400).json({ message: "Email dan OTP wajib diisi" });

	const user = await User.findOne({ email });
	if (!user) return res.status(404).json({ message: "User tidak ditemukan" });

	const otpValidation = validateOTP(user.otp, user.otpExpiration, otp);
	if (!otpValidation.isValid)
		return res.status(400).json({ message: otpValidation.message });

	await User.findByIdAndUpdate(user._id, {
		otp: undefined,
		otpExpiration: undefined,
	});

	const token = signToken({
		id: user._id,
		email: user.email,
		role: user.role,
		name: user.name,
	});

	res.cookie(COOKIE_NAME, token, getCookieOptions());

	res.json({
		message: "Login berhasil",
		token,
		user: {
			id: user._id,
			email: user.email,
			role: user.role,
			name: user.name,
		},
	});
});

// 5. Resend Registration OTP
exports.resendRegistrationOTP = asyncHandler(async (req, res) => {
	const { email } = req.body;
	if (!email) return res.status(400).json({ message: "Email wajib diisi" });
	const user = await User.findOne({ email });
	if (!user) return res.status(404).json({ message: "User tidak ditemukan" });
	if (user.isVerified)
		return res.status(400).json({ message: "User sudah terverifikasi" });

	const otp = generateOTP();
	const otpExpiration = generateOTPExpiration();
	await User.findByIdAndUpdate(user._id, { otp, otpExpiration });

	let demoOtpForFallback = null;
	if (process.env.NODE_ENV !== "production") {
		demoOtpForFallback = otp;
	} else {
		try {
			await sendOTPEmail(
				email,
				otp,
				"Verifikasi Email Pendaftaran - Perpustakaan Naratama"
			);
		} catch (err) {
			console.error("EMAIL GAGAL, pake fallback demoOtp:", err.message);
			demoOtpForFallback = otp;
		}
	}

	res.json({
		message: "OTP pendaftaran dikirim ulang.",
		demoOtp: demoOtpForFallback,
	});
});

// 6. Resend Login OTP
exports.resendLoginOTP = asyncHandler(async (req, res) => {
	const { email } = req.body;
	if (!email) return res.status(400).json({ message: "Email wajib diisi" });
	const user = await User.findOne({ email });
	if (!user) return res.status(404).json({ message: "User tidak ditemukan" });

	const otp = generateOTP();
	const otpExpiration = generateOTPExpiration();
	await User.findByIdAndUpdate(user._id, { otp, otpExpiration });

	let demoOtpForFallback = null;
	if (process.env.NODE_ENV !== "production") {
		demoOtpForFallback = otp;
	} else {
		try {
			await sendOTPEmail(
				email,
				otp,
				"Kode Verifikasi Login - Perpustakaan Naratama"
			);
		} catch (err) {
			console.error("EMAIL GAGAL, pake fallback demoOtp:", err.message);
			demoOtpForFallback = otp;
		}
	}

	res.json({
		message: "OTP login dikirim ulang.",
		demoOtp: demoOtpForFallback,
	});
});

// 7. Google Auth (Initiate)
exports.googleAuth = passport.authenticate("google", {
	scope: ["profile", "email"],
	session: false,
});

// 8. Google Auth (Callback)
exports.googleCallbackSuccess = asyncHandler(async (req, res) => {
	if (!req.user) {
		return res.redirect(
			`${process.env.FRONTEND_SUCCESS_REDIRECT}/sign-in?error=google-failed`
		);
	}

	const user = req.user;

	const token = signToken({
		id: user._id,
		email: user.email,
		role: user.role,
		name: user.name,
	});

	res.cookie(COOKIE_NAME, token, getCookieOptions());

	// FIX: LANGSUNG KE /dashboard BAWA TOKEN
	res.redirect(`${process.env.FRONTEND_SUCCESS_REDIRECT}/dashboard?token=${token}`);
});

// 9. Logout
exports.logout = asyncHandler(async (req, res) => {
	res.clearCookie(COOKIE_NAME, getCookieOptions());
	res.json({ message: "Berhasil logout" });
});

// 10. Forgot Password
exports.forgotPassword = asyncHandler(async (req, res) => {
	const { email } = req.body;
	const user = await User.findOne({ email });

	if (!user) {
		return res.status(404).json({ message: "User tidak ditemukan." });
	}

	const otp = generateOTP();
	const otpExpiration = generateOTPExpiration();
	user.otp = otp;
	user.otpExpiration = otpExpiration;
	await user.save();

	let demoOtpForFallback = null;
	if (process.env.NODE_ENV !== "production") {
		demoOtpForFallback = otp;
	} else {
		try {
			await sendOTPEmail(
				email,
				otp,
				"Reset Password - Perpustakaan Naratama"
			);
		} catch (err) {
			console.error("EMAIL GAGAL, pake fallback demoOtp:", err.message);
			demoOtpForFallback = otp;
		}
	}

	res.status(200).json({
		message: "OTP untuk reset password telah dikirim ke email Anda.",
		demoOtp: demoOtpForFallback,
	});
});

// 11. Reset Password
exports.resetPassword = asyncHandler(async (req, res) => {
	const { email, otp, newPassword } = req.body;
	const user = await User.findOne({ email });

	if (!user) {
		return res.status(404).json({ message: "User tidak ditemukan." });
	}

	const otpValidation = validateOTP(user.otp, user.otpExpiration, otp);
	if (!otpValidation.isValid) {
		return res.status(400).json({ message: otpValidation.message });
	}

	const hashedPassword = await bcrypt.hash(newPassword, SALT_ROUNDS);

	user.password = hashedPassword;
	user.otp = undefined;
	user.otpExpiration = undefined;
	await user.save();

	res.status(200).json({ message: "Password berhasil direset." });
});

// 12. Get Current User (Profile)
exports.getMe = asyncHandler(async (req, res) => {
	const user = await User.findById(req.user.id).select("-password -otp");
	if (!user) {
		return res.status(404).json({ message: "User tidak ditemukan." });
	}
	res.json(user);
});

// 13. Update Profile
exports.updateMe = asyncHandler(async (req, res) => {
	const { name, profilePicture } = req.body;
	const user = await User.findById(req.user.id);

	if (!user) {
		return res.status(404).json({ message: "User tidak ditemukan." });
	}

	if (name) user.name = name;
	if (profilePicture) user.profilePicture = profilePicture;

	const updatedUser = await user.save();

	res.json({
		message: "Profil berhasil diperbarui",
		user: {
			name: updatedUser.name,
			email: updatedUser.email,
			profilePicture: updatedUser.profilePicture,
		},
	});
});