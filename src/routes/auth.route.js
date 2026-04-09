import {Router} from "express"  
import * as authController from "../controllers/auth.controller.js"


const  authRouter = Router()

/**
 * POST /api/auth/register
 */

authRouter.post("/register",authController.register)

/**
 * GET /api/auth/get-me
 */
authRouter.get("/get-me",authController.getMe)

/**
 * POST /api/auth/refresh-token
 */

authRouter.post("/refresh-token",authController.refreshToken)


/**
 * POST /api/auth/login
 */
authRouter.post("/login",authController.login)


 

/**
 * POST /api/auth/logout
 */

authRouter.post("/logout",authController.logout)


/**
 * GET/api/auth/logout-all
 */

authRouter.get("/logout-all",authController.logoutAll)


export default authRouter;

