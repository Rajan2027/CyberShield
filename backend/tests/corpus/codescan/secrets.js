// --- hardcoded secrets
const password = "Sup3rS3cretPassw0rd!"; // expect: hardcoded-secret
const apiKey = "sk_live_51HxyzABCDEFGH123456"; // expect: hardcoded-secret
const config = { dbPassword: "prod-db-Pa55w0rd-2024", host: "db.internal" }; // expect: hardcoded-secret
let authToken; authToken = "ghp_abcdefghijklmnopqrstuvwxyz0123456789"; // expect: hardcoded-secret
const awsKey = "AKIAABCDEFGHIJKLMNOP"; // expect: aws-access-key
const awsTemp = "ASIAABCDEFGHIJKLMNOP"; // expect: aws-access-key
const pem = "-----BEGIN RSA PRIVATE KEY-----"; // expect: hardcoded-private-key
const pw = process.env.DB_PASSWORD;
const password2 = process.env.PASSWORD || "";
const passwordLabel = "Enter your password here";
const passwordHint = "At least 12 characters";
const placeholderToken = "<your-token-here>";
const secretFromConfig = config.get("secret");
const apiKeyEmpty = "";
const tokenType = "bearer";
const passwordField = document.getElementById("password");
const exampleKey = "your_api_key_goes_here";
const fixture = { password: "changeme" };
const cacheKey = `user:${id}:profile`;
const secretMessage = `The secret is ${value}`;
// const password = "Commented0ut-Secret1!";
function login(password, token) { return api.post("/login", { password, token }); }
