const { otpMap } = require("../otpStore");
const nodemailer = require("nodemailer");

require("dotenv").config();

const transporter = nodemailer.createTransport({
  service: "gmail",
  auth: {
    user: process.env.EMAIL_FROM,
    pass: process.env.EMAIL_PASS,
  },
});

module.exports = async function sendOtp(req, res) {
  const { email } = req.body;
  if (!email) return res.status(400).send("Email required");

  const otp = Math.floor(100000 + Math.random() * 900000).toString();
  const expires = Date.now() + 5 * 60 * 1000;

  otpMap[email] = { otp, expires };

try {
  await transporter.sendMail({
    from: process.env.EMAIL_FROM,
    to: email,
    subject: "SecurePass - Your One-Time Password (OTP)",
    text: `
Hello,

Thank you for using SecurePass.

Your One-Time Password (OTP) is:

  ${otp}

This code is valid for 5 minutes. Please enter it on the verification screen to continue.

⚠️ Do not share this OTP with anyone. We will never ask for it via phone, email, or chat.

If you did not request this OTP, please ignore this message.

Best regards,  
The SecurePass Team
    `.trim(),
  });
  res.status(200).send("OTP sent");
} catch (err) {
  console.error("Failed to send email:", err);
  res.status(500).send("Failed to send OTP");
}

};
