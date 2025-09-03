import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";
import User from "../models/user.model.js";
import userModel from "../models/user.model.js";
import transporter from "../config/nodemailer.js";
import { EMAIL_VERIFY_TEMPLATE, PASSWORD_RESET_TEMPLATE } from "../config/emailTemplates.js";



//* User Registration

export const register = async (req, res) => {
  const {name, email, password} = req.body;

  if(!name || !email || !password) {
    return res.json({success:false, message: "Missing Details"})
  }

  try {

    const existingUser = await userModel.findOne({email});

    if(existingUser) {
      return res.json({success:false, message: "User already exists" })
    }

    const hashedPassword = await bcrypt.hash(password, 10);

    const user = new userModel({name, email, password: hashedPassword});
    await user.save();

    const token = jwt.sign({id: user._id}, process.env.JWT_SECRET, {expiresIn: "7d"});

    res.cookie('token', token, {
      httpOnly: true,
      secure: process.env.NODE_ENV === "production",
      sameSite: process.env.NODE_ENV === "production" ? 'none' : 'lax',
      maxAge: 1000 * 60 * 60 * 24 * 7,
      path: '/'
    });

    const mailOptions = {
      from: process.env.SENDER_EMAIL,
      to: email,
      subject: "Welcome to MERN Auth",
      text: `${name}, welcome to MERN Auth. Your account has been created successfully with email id: ${email}`,
    }

    await transporter.sendMail(mailOptions);

    return res.json({success: true});

  } catch(err) {
    res.json({success: false, message: err.message})
  }
}


//* User Login

export const login = async(req, res) => {
  const {email, password} = req.body;

  if(!email || !password) {
    return res.json({success:false, message: "Email and Password required"})
  }

  try {

    const user = await userModel.findOne({email});

    if(!user) {
      return res.json({success: false, message: "Invalid Email."})
    }

    const isMatch = await bcrypt.compare(password, user.password);

    if(!isMatch) {
      return res.json({success: false, message: "Invalid Password."})
    }

    const token = jwt.sign({id: user._id}, process.env.JWT_SECRET, {expiresIn: "7d"});

    res.cookie('token', token, {
      httpOnly: true,
      secure: process.env.NODE_ENV === "production",
      sameSite: process.env.NODE_ENV === "production" ? 'none' : 'lax',
      maxAge: 1000 * 60 * 60 * 24 * 7,
      path: '/'
    });

    return res.json({success:true})



  } catch(err) {
    return res.json({success: false, message: err.message});
  }
}


//* User Logout

export const logout = async(req, res) => {

  try {

    res.clearCookie('token', {
      httpOnly: true,
      secure: process.env.NODE_ENV === "production",
      sameSite: process.env.NODE_ENV === "production" ? 'none' : 'lax',
      path: '/'
    })

    return res.json({success: true, message: "logged Out"}); 

  } catch(err) {
    return res.json({success: false, message: err.message});
  }
}


//* User Verification

export const sendVerifyOtp = async(req, res) => {
  try {
    const {userId} = req;

    const user = await userModel.findById(userId);

    if(user.isAccountVerified === true) {
      return res.json({success: false, message: "Account already verified"});
    }

    const otp = String(Math.floor(100000 + Math.random() * 900000));

    user.verifyOtp = otp;
    user.verifyOtpExpireAt = Date.now() + 15 * 60 * 1000;

    await user.save();

    const mailOption = {
      from: process.env.SENDER_EMAIL,
      to: user.email,
      subject: "Account Verification",
      // text: `Your account verification otp is ${otp}`,
      html: EMAIL_VERIFY_TEMPLATE.replace("{{otp}}", otp).replace("{{email}}", user.email)
    }

    await transporter.sendMail(mailOption);

    res.json({success: true, message: "OTP sent successfully"});

  } catch(err) {
    return res.json({success: false, message: err.message});
  }
}



export const verifyEmail = async(req, res) => {
  const {userId} = req;
  const {otp} = req.body;

  if(!userId || !otp) {
    return res.json({success: false, message: "UserId and OTP required"});
  }

  try {
    
    const user = await userModel.findById(userId);

    if(!user) {
      return res.json({success: false, message: "User not found"});
    }

    if(user.verifyOtp === '' || user.verifyOtp !== otp) {
      return res.json({success: false, message: "Invalid OTP"});
    }

    if(user.verifyOtpExpireAt < Date.now()) {
      return res.json({success: false, message: "OTP Expired"});
    }
    
    if(user.isAccountVerified) {
      return res.json({success: false, message: "Account already verified"});
    }

    user.isAccountVerified = true;
    user.verifyOtp = '';
    user.verifyOtpExpireAt = 0;

    await user.save();

    return res.json({success: true, message: "Account verified successfully"});

  } catch(err) {
    return res.json({success: false, message: err.message});
  }
}


export const isAuthenticated = async(req, res) => {
  try {
    return res.json({success: true});
  } catch (err) {
    return res.json({success: false, message: err.message});
  }
}


//* Send Password Reset OTP

export const sendResetOtp = async(req, res) => {

  const {email} = req.body;

  if(!email) {
    return res.json({success: false, message: "Email required"});
  }

  try {
   
    const user = await userModel.findOne({email});

    if(!user) {
      return res.json({success: false, message: "User not found"});
    }

    const otp = String(Math.floor(100000 + Math.random() * 900000));

    user.resetOtp = otp;
    user.resetOtpExpireAt = Date.now() + 15 * 60 * 1000;
    await user.save();

    const mailOption = {
      from: process.env.SENDER_EMAIL,
      to: user.email,
      subject: "Password Reset OTP",
      // text: `Your password reset otp is ${otp}. Use this otp to reset your password.`
      html: PASSWORD_RESET_TEMPLATE.replace("{{otp}}", otp).replace("{{email}}", user.email)
    }
    await transporter.sendMail(mailOption);

    return res.json({success: true, message: "OTP sent successfully"});

  } catch (err) {
    return res.json({success: false, message: err.message});
  }
}



//* Reset Password

export const resetPassword =  async (req, res) => {
  const {email, otp, newPassword} = req.body;

  if(!email || !otp || !newPassword) {
    return res.json({success: false, message: "Email, OTP and New Password required"});
  }

  try {

    const user = await userModel.findOne({email});

    if(!user) {
      return res.json({success: false, message: "User not found"});
    }

    if(user.resetOtp === '' || user.resetOtp !== otp) {
      return res.json({success: false, message: "Invalid OTP"});
    }

    if(user.resetOtpExpireAt < Date.now()) {
      return res.json({success: false, message: "OTP Expired"});
    }

    const hashedPassword = await bcrypt.hash(newPassword, 10);

    user.password = hashedPassword;
    user.resetOtp = '';
    user.resetOtpExpireAt = 0;

    await user.save();

    return res.json({success: true, message: "Password reset successfully"});

  } catch(err) {
    return res.json({success: false, message: err.message});
  }
}
