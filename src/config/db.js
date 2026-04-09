import mongoose from "mongoose"
import configDb from "./config.js"

const connectDb = async ()=>{
    try {
        await mongoose.connect(configDb.MONGO_URI)
        console.log("Database Connected Successfully")
    } catch(error){
        console.error("Database connection failed:", error)
        process.exit(1)
    }
}

export default connectDb