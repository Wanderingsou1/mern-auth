import jwt from "jsonwebtoken";

const userAuth = (req, res, next) => {
  const {token} = req.cookies;

  if(!token) {
    return res.status(200).json({ success: false, message: "Not logged in" });
  }

  try {
    
    const tokenDecode = jwt.verify(token, process.env.JWT_SECRET);

    if(tokenDecode.id) {
      req.userId = tokenDecode.id;
    } else {
      return res.status(401).json({success: false, message: "Unauthorized. Login Again."});
    }

    next();

  } catch (err) {
    return res.json({success: false, message: err.message});
  }
}

export default userAuth;