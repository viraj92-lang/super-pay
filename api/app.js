import fs from "fs";
import path from "path";
import crypto from "crypto";

function verifySession(req) {
  const cookieHeader = req.headers.cookie || "";
  const match = cookieHeader.match(/(?:^|;\s*)sp_session=([^;]+)/);
  if (!match) return false;

  const [payload, sig] = match[1].split(".");
  if (!payload || !sig) return false;

  const sessionSecret = process.env.SESSION_SECRET || "change-this-secret";
  const expected = crypto.createHmac("sha256", sessionSecret).update(payload).digest("base64url");
  if (sig !== expected) return false;

  try {
    const data = JSON.parse(Buffer.from(payload, "base64url").toString("utf8"));
    return Boolean(data.mobile) && Number(data.exp) > Date.now();
  } catch (_) {
    return false;
  }
}

export default function handler(req, res) {
  if (!verifySession(req)) {
    return res.status(404).send("Not Found");
  }

  const filePath = path.join(process.cwd(), "views", "app.html");
  const html = fs.readFileSync(filePath, "utf8");
  res.setHeader("Content-Type", "text/html; charset=utf-8");
  return res.status(200).send(html);
}
