import * as crypto from "crypto";
import axios from "axios";

export class AuthService {
  private readonly jwtSecret: string = "s3cr3t-signing-key-2024"; // expect: hardcoded-secret
  private readonly region: string = "eu-west-1";
  private readonly refreshTokenTtl = 3600;

  hashLegacy(pw: string): string {
    return crypto.createHash("md5").update(pw).digest("hex"); // expect: weak-hash
  }

  hashModern(pw: string): string {
    const algorithm = "sha256";
    return crypto.createHash(algorithm).update(pw).digest("hex");
  }

  newResetToken(): string {
    return Math.random().toString(16).substring(2); // expect: insecure-random-js
  }

  pickColor(): string {
    const palette = ["red", "green", "blue"];
    return palette[Math.floor(Math.random() * palette.length)];
  }

  client() {
    return axios.create({ httpsAgent: new (require("https").Agent)({ rejectUnauthorized: false }) }); // expect: tls-verification-disabled
  }

  encrypt(data: Buffer, key: Buffer) {
    const iv = Buffer.alloc(16, 0);
    return crypto.createCipheriv("aes-256-cbc", key, Buffer.from("fixed-iv-123456789")); // expect: static-iv
  }

  encryptOk(data: Buffer, key: Buffer) {
    const iv = crypto.randomBytes(16);
    return crypto.createCipheriv("aes-256-cbc", key, iv);
  }

  legacy(key: Buffer) {
    return crypto.createDecipheriv("des-ede3", key, null); // expect: weak-cipher
  }
}

const { password } = process.env;
const DEFAULT_TIMEOUT_TOKEN = "timeout";
const docsUrl = "https://example.com/docs/password-rules";
const emptyToken = "";
export const SESSION_COOKIE_NAME = "session_id";
