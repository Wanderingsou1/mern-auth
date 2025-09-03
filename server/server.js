import express from 'express';
import cors from 'cors';
import 'dotenv/config';
import cookieParser from 'cookie-parser';
import mongoose from 'mongoose';
import connectDB from './config/mongodb.js';
import authRouter from './routes/auth.routes.js';
import userRouter from './routes/user.routes.js';

const app = express();
const PORT = process.env.PORT || 8080
connectDB();

const allowedOrigins = ['http://localhost:5173']

app.use(express.json());
app.use(cors({origin:allowedOrigins, credentials: true}));
app.use(cookieParser());


//* API Endpoints

app.get('/', (req, res)=> {
  res.send('Hello world')
})

app.use('/api/auth', authRouter);
app.use('/api/user', userRouter); 

app.listen(PORT, () => {
  console.log(`Server started on port http://localhost:${PORT}`);
})