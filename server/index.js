const express = require("express");
const cors = require("cors");
const dotenv = require("dotenv");
dotenv.config();

const sendOtp = require("./api/send-otp");
const verifyOtp = require("./api/verify-otp");

const app = express();
app.use(cors());
app.use(express.json());

app.post("/send-otp", sendOtp);
app.post("/verify-otp", verifyOtp);

const PORT = 5000;
app.listen(PORT, () => console.log(`🔐 Local OTP server running at http://localhost:${PORT}`));
