const { otpMap } = require("../otpStore");

module.exports = function verifyOtp(req, res) {
  const { email, otp } = req.body;
  const stored = otpMap[email];

  if (!stored || Date.now() > stored.expires) {
    return res.status(403).send("OTP expired or invalid");
  }

  if (stored.otp === otp) {
    delete otpMap[email];
    return res.status(200).send("OTP verified");
  }

  res.status(403).send("Invalid OTP");
};
