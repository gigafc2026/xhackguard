// Deliberately vulnerable fixture - DOM XSS + JWT handling (Node/Express)

const express = require("express");
const jwt = require("jsonwebtoken");
const { exec } = require("child_process");

const app = express();

const jwtSecret = "hardcoded-jwt-secret-abc123";
const adminPassword = "Admin@2024!x9Qz";
const stripeKey = "{{STRIPE_LIVE_KEY}}";

// 1. Reflected XSS - request data written straight into the response
app.get("/greet", (req, res) => {
  res.send("<h1>Hello " + req.query.name + "</h1>");
});

// 2. SQL injection - template literal into query
app.get("/item", (req, res) => {
  const id = req.query.id;
  db.query(`SELECT * FROM items WHERE id = ${id}`, (e, rows) => res.json(rows));
});

// 3. OS command injection
app.get("/run", (req, res) => {
  const cmd = req.query.cmd;
  exec("convert " + cmd, (e, out) => res.send(out));
});

// 4. JWT decoded but never verified
app.get("/me", (req, res) => {
  const decoded = jwt.decode(req.headers.authorization);
  res.json(decoded);
});

// 5. Privilege from client input
app.post("/profile", (req, res) => {
  const role = req.body.role;
  const is_admin = req.body.is_admin;
  db.query("UPDATE users SET role = ? WHERE id = ?", [role, req.body.id]);
  res.send("updated");
});

// 6. Sensitive data in logs
app.post("/login", (req, res) => {
  const password = req.body.password;
  const token = req.body.token;
  console.log("login attempt password=" + password + " token=" + token);
  res.send("ok");
});

// 7. CORS reflecting any origin with credentials
app.use((req, res, next) => {
  res.setHeader("Access-Control-Allow-Origin", req.headers.origin);
  res.setHeader("Access-Control-Allow-Credentials", "true");
  next();
});

// 8. TLS verification disabled on an outbound call
const https = require("https");
const agent = new https.Agent({ rejectUnauthorized: false });

// 9. Token in localStorage
const script = `
  localStorage.setItem("authToken", token);
  document.getElementById("out").innerHTML = location.hash.slice(1);
`;

// 10. Unchecked postMessage listener
window.addEventListener("message", function (event) {
  document.write(event.data);
});

module.exports = app;
