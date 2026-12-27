import crypto from "crypto";

export default function handler(req, res) {
  if (req.method !== "POST") {
    return res.status(404).send("Not Found");
  }

  const { mobile, password } = req.body || {};
  const allowedMobile = process.env.LOGIN_MOBILE || "";
  const allowedPassword = process.env.LOGIN_PASSWORD || "";
  const sessionSecret = process.env.SESSION_SECRET || "change-this-secret";

  if (!allowedMobile || !allowedPassword || mobile !== allowedMobile || password !== allowedPassword) {
    return res.status(404).send("Not Found");
  }

  const payload = Buffer.from(JSON.stringify({ mobile, exp: Date.now() + 86400000 })).toString("base64url");
  const sig = crypto.createHmac("sha256", sessionSecret).update(payload).digest("base64url");
  const token = `${payload}.${sig}`;

  res.setHeader(
    "Set-Cookie",
    `sp_session=${token}; HttpOnly; Path=/; SameSite=Lax; Max-Age=86400`
  );
  return res.status(200).json({ ok: true });
}
