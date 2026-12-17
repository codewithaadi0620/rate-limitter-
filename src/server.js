require("dotenv").config();

const express = require("express");
const redisClient = require("./config/redis");

const app = express();

app.use(express.json());

app.get("/", (req, res) => {
    res.json({
        message: "Welcome to RateGuard API",
        status: "running"
    });
});

const PORT = process.env.PORT || 3000;

async function startServer() {
    try {
        await redisClient.connect();

        console.log("Redis connected successfully");

        app.listen(PORT, () => {
            console.log(`RateGuard running on port ${PORT}`);
        });

    } catch (error) {
        console.error("Server startup failed:", error);
        process.exit(1);
    }
}

startServer();