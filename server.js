import app from "./src/app.js"
import  connectDb  from "./src/config/db.js"

(async () => {
    try {
        await connectDb();
        
        app.listen(3000,()=>{
            console.log("Server is running on PORT 3000")
        })
    } catch (error) {
        console.error("Failed to start server:", error)
        process.exit(1)
    }
})()