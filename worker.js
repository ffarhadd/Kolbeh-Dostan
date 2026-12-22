const encoder = new TextEncoder();

function toHex(buffer) {
  return Array.from(new Uint8Array(buffer))
    .map(b => b.toString(16).padStart(2, "0"))
    .join("");
}

async function sha256(value) {
  return toHex(await crypto.subtle.digest(
    "SHA-256",
    typeof value === "string" ? encoder.encode(value) : value
  ));
}

async function hmac(key, value) {
  const cryptoKey = await crypto.subtle.importKey(
    "raw", key, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]
  );
  return new Uint8Array(await crypto.subtle.sign(
    "HMAC", cryptoKey, encoder.encode(value)
  ));
}

async function getSigningKey(secret, date, region) {
  const kDate = await hmac(encoder.encode("AWS4" + secret), date);
  const kRegion = await hmac(kDate, region);
  const kService = await hmac(kRegion, "s3");
  return await hmac(kService, "aws4_request");
}

async function checkFilebase(env) {
  try {
    const endpoint = env.S3_ENDPOINT;
    const bucket = env.S3_BUCKET;
    const accessKey = env.S3_ACCESS_KEY_ID;
    const secretKey = env.S3_SECRET_ACCESS_KEY;
    const region = env.S3_REGION || "auto";

    if (!endpoint || !bucket || !accessKey || !secretKey) {
      return { success: false, error: "Filebase configuration is incomplete" };
    }

    const url = new URL(endpoint);
    const now = new Date();
    const date = now.toISOString().replace(/[:-]|\.\d{3}/g, "");
    const dateStamp = date.slice(0, 8);
    const payloadHash = await sha256("");
    const canonicalUri = `/${bucket}`;
    const canonicalHeaders =
      `host:${url.host}\n` +
      `x-amz-content-sha256:${payloadHash}\n` +
      `x-amz-date:${date}\n`;
    const signedHeaders = "host;x-amz-content-sha256;x-amz-date";
    const canonicalRequest = [
      "HEAD", canonicalUri, "", canonicalHeaders, signedHeaders, payloadHash
    ].join("\n");
    const credentialScope = `${dateStamp}/${region}/s3/aws4_request`;
    const stringToSign = [
      "AWS4-HMAC-SHA256", date, credentialScope, await sha256(canonicalRequest)
    ].join("\n");
    const signingKey = await getSigningKey(secretKey, dateStamp, region);
    const signature = toHex(await crypto.subtle.sign(
      "HMAC",
      await crypto.subtle.importKey(
        "raw", signingKey, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]
      ),
      encoder.encode(stringToSign)
    ));
    const authorization =
      `AWS4-HMAC-SHA256 Credential=${accessKey}/${credentialScope}, ` +
      `SignedHeaders=${signedHeaders}, Signature=${signature}`;

    const response = await fetch(`${url.origin}${canonicalUri}`, {
      method: "HEAD",
      headers: {
        "x-amz-date": date,
        "x-amz-content-sha256": payloadHash,
        "Authorization": authorization
      }
    });

    return {
      success: response.status >= 200 && response.status < 300,
      http_status: response.status
    };
  } catch (error) {
    console.error("FILEBASE ERROR:", error?.stack || error?.message);
    return { success: false, error: "Filebase connection failed" };
  }
}


function rfc3986(value) {
  return encodeURIComponent(String(value)).replace(/[!'()*]/g, ch =>
    "%" + ch.charCodeAt(0).toString(16).toUpperCase()
  );
}
function canonicalQuery(params) {
  return params.map(([k, v]) => [rfc3986(k), rfc3986(v)])
    .sort((a, b) => a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : 0)
    .map(([k, v]) => k + "=" + v).join("&");
}
function s3ObjectPath(bucket, key) {
  return "/" + rfc3986(bucket) + "/" + key.split("/").map(rfc3986).join("/");
}
async function s3SignedRequest(env, method, key, query = [], body = "") {
  const endpoint = new URL(env.S3_ENDPOINT);
  const region = env.S3_REGION || "auto";
  const now = new Date();
  const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, "");
  const dateStamp = amzDate.slice(0, 8);
  const payloadHash = await sha256(body);
  const path = s3ObjectPath(env.S3_BUCKET, key);
  const q = canonicalQuery(query);
  const headers = "host:" + endpoint.host + "\n" +
    "x-amz-content-sha256:" + payloadHash + "\n" +
    "x-amz-date:" + amzDate + "\n";
  const signedHeaders = "host;x-amz-content-sha256;x-amz-date";
  const canonicalRequest = [method, path, q, headers, signedHeaders, payloadHash].join("\n");
  const scope = dateStamp + "/" + region + "/s3/aws4_request";
  const stringToSign = ["AWS4-HMAC-SHA256", amzDate, scope, await sha256(canonicalRequest)].join("\n");
  const signingKey = await getSigningKey(env.S3_SECRET_ACCESS_KEY, dateStamp, region);
  const keyObject = await crypto.subtle.importKey("raw", signingKey,
    { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const signature = toHex(await crypto.subtle.sign("HMAC", keyObject, encoder.encode(stringToSign)));
  const authorization = "AWS4-HMAC-SHA256 Credential=" + env.S3_ACCESS_KEY_ID + "/" + scope +
    ", SignedHeaders=" + signedHeaders + ", Signature=" + signature;
  return fetch(endpoint.origin + path + (q ? "?" + q : ""), {
    method,
    headers: {
      "x-amz-date": amzDate,
      "x-amz-content-sha256": payloadHash,
      "Authorization": authorization,
      ...(body ? { "Content-Type": "application/xml" } : {})
    },
    body: body || undefined
  });
}
async function presignUploadPart(env, key, uploadId, partNumber) {
  const endpoint = new URL(env.S3_ENDPOINT);
  const now = new Date();
  const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, "");
  const dateStamp = amzDate.slice(0, 8);
  const region = env.S3_REGION || "auto";
  const scope = dateStamp + "/" + region + "/s3/aws4_request";
  const params = [
    ["X-Amz-Algorithm", "AWS4-HMAC-SHA256"],
    ["X-Amz-Credential", env.S3_ACCESS_KEY_ID + "/" + scope],
    ["X-Amz-Date", amzDate],
    ["X-Amz-Expires", "900"],
    ["X-Amz-SignedHeaders", "host"],
    ["partNumber", String(partNumber)],
    ["uploadId", uploadId]
  ];
  const path = s3ObjectPath(env.S3_BUCKET, key);
  const q = canonicalQuery(params);
  const canonicalRequest = ["PUT", path, q, "host:" + endpoint.host + "\n", "host", "UNSIGNED-PAYLOAD"].join("\n");
  const stringToSign = ["AWS4-HMAC-SHA256", amzDate, scope, await sha256(canonicalRequest)].join("\n");
  const signingKey = await getSigningKey(env.S3_SECRET_ACCESS_KEY, dateStamp, region);
  const keyObject = await crypto.subtle.importKey("raw", signingKey,
    { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const signature = toHex(await crypto.subtle.sign("HMAC", keyObject, encoder.encode(stringToSign)));
  return endpoint.origin + path + "?" + q + "&X-Amz-Signature=" + signature;
}
function xmlValue(xml, name) {
  const match = xml.match(new RegExp("<" + name + ">([\\s\\S]*?)</" + name + ">"));
  return match ? match[1].replace(/&amp;/g, "&").replace(/&lt;/g, "<").replace(/&gt;/g, ">") : "";
}
async function handleUploadStart(request, env, user) {
  const body = await readAdminJson(request, 8192);
  if (!body) return response({ success: false, error: "درخواست نامعتبر است." }, 400, ALLOWED_ORIGIN);
  const title = typeof body.title === "string" ? body.title.trim() : "";
  const originalName = typeof body.originalName === "string" ? body.originalName.trim() : "";
  const description = typeof body.description === "string" ? body.description.trim() : "";
  const mimeType = typeof body.mimeType === "string" ? body.mimeType.trim().slice(0, 160) : "application/octet-stream";
  const fileSize = Number(body.fileSize);
  const categoryId = typeof body.categoryId === "string" && body.categoryId ? body.categoryId : null;
  if (!title || title.length > 160 || !originalName || originalName.length > 255 ||
      /[\/\x00-\x1f]/.test(originalName) || !Number.isSafeInteger(fileSize) ||
      fileSize < 1 || fileSize > 314572800 || description.length > 2000) {
    return response({ success: false, error: "مشخصات فایل معتبر نیست یا حجم آن بیش از ۳۰۰ مگابایت است." }, 400, ALLOWED_ORIGIN);
  }
  if (categoryId) {
    const category = await env.DB.prepare("SELECT id FROM categories WHERE id = ?").bind(categoryId).first();
    if (!category) return response({ success: false, error: "دسته‌بندی پیدا نشد." }, 400, ALLOWED_ORIGIN);
  }
  const now = new Date().toISOString();
  const usage = await env.DB.prepare(
    "SELECT COALESCE((SELECT SUM(file_size) FROM files WHERE status='active'),0) AS stored, " +
    "COALESCE((SELECT SUM(file_size) FROM upload_sessions WHERE status IN ('uploading','completing') AND expires_at > ?),0) AS reserved"
  ).bind(now).first();
  if ((usage.stored || 0) + (usage.reserved || 0) + fileSize > 2147483648) {
    return response({ success: false, error: "فضای ذخیره‌سازی کافی نیست؛ سقف کل ۲ گیگابایت است." }, 413, ALLOWED_ORIGIN);
  }
  const id = crypto.randomUUID();
  const objectKey = "uploads/" + id;
  let uploadId = "";
  try {
    const started = await s3SignedRequest(env, "POST", objectKey, [["uploads", ""]]);
    const xml = await started.text();
    if (!started.ok) {
      console.error("S3 multipart initiation failed:", started.status, xml.slice(0, 500));
      return response({ success: false, error: "شروع آپلود در فضای ذخیره‌سازی ناموفق بود." }, 502, ALLOWED_ORIGIN);
    }
    uploadId = xmlValue(xml, "UploadId");
    if (!uploadId) throw new Error("Missing multipart UploadId");
    const expiresAt = new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString();
    await env.DB.prepare(
      "INSERT INTO upload_sessions (id,user_id,upload_id,object_key,title,description,original_name,mime_type,file_size,category_id,status,expires_at) VALUES (?,?,?,?,?,?,?,?,?,?,'uploading',?)"
    ).bind(id,user.user_id,uploadId,objectKey,title,description,originalName,mimeType,fileSize,categoryId,expiresAt).run();
    return response({ success: true, uploadSessionId: id, partSize: 10485760,
      totalParts: Math.ceil(fileSize / 10485760), expiresAt }, 201, ALLOWED_ORIGIN);
  } catch (error) {
    if (uploadId) {
      try { await s3SignedRequest(env, "DELETE", objectKey, [["uploadId", uploadId]]); } catch {}
    }
    console.error("UPLOAD START ERROR:", error?.message || String(error));
    return response({ success: false, error: "ثبت جلسه آپلود ناموفق بود." }, 500, ALLOWED_ORIGIN);
  }
}
async function getOwnedUpload(env, id, userId) {
  return env.DB.prepare(
    "SELECT * FROM upload_sessions WHERE id=? AND user_id=? AND status='uploading' AND expires_at>?"
  ).bind(id,userId,new Date().toISOString()).first();
}
async function handleUploadPartUrl(request, env, user) {
  const body = await readAdminJson(request, 4096);
  if (!body || typeof body.uploadSessionId !== "string") return response({ success: false, error: "درخواست نامعتبر است." }, 400, ALLOWED_ORIGIN);
  const partNumber = Number(body.partNumber);
  const session = await getOwnedUpload(env, body.uploadSessionId, user.user_id);
  if (!session) return response({ success: false, error: "جلسه آپلود معتبر یا فعال نیست." }, 404, ALLOWED_ORIGIN);
  const count = Math.ceil(session.file_size / 10485760);
  if (!Number.isInteger(partNumber) || partNumber < 1 || partNumber > count || partNumber > 10000)
    return response({ success: false, error: "شماره قطعه نامعتبر است." }, 400, ALLOWED_ORIGIN);
  return response({ success: true, url: await presignUploadPart(env, session.object_key, session.upload_id, partNumber), expiresIn: 900 }, 200, ALLOWED_ORIGIN);
}
async function handleUploadComplete(request, env, user) {
  const body = await readAdminJson(request, 65536);
  if (!body || typeof body.uploadSessionId !== "string" || !Array.isArray(body.parts))
    return response({ success: false, error: "فهرست قطعات نامعتبر است." }, 400, ALLOWED_ORIGIN);
  const session = await getOwnedUpload(env, body.uploadSessionId, user.user_id);
  if (!session) return response({ success: false, error: "جلسه آپلود معتبر یا فعال نیست." }, 404, ALLOWED_ORIGIN);
  const expectedCount = Math.ceil(session.file_size / 10485760);
  if (body.parts.length !== expectedCount) return response({ success: false, error: "تعداد قطعات آپلود کامل نیست." }, 400, ALLOWED_ORIGIN);
  const parts = [];
  for (let i = 0; i < body.parts.length; i++) {
    const p = body.parts[i];
    if (!p || Number(p.partNumber) !== i + 1 || typeof p.etag !== "string" ||
        p.etag.length > 200 || !/^"?[A-Fa-f0-9-]+"?$/.test(p.etag))
      return response({ success: false, error: "اطلاعات یکی از قطعات نامعتبر است." }, 400, ALLOWED_ORIGIN);
    parts.push({ number: i + 1, etag: p.etag.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;") });
  }
  const xml = "<CompleteMultipartUpload>" + parts.map(p =>
    "<Part><PartNumber>" + p.number + "</PartNumber><ETag>" + p.etag + "</ETag></Part>"
  ).join("") + "</CompleteMultipartUpload>";
  const lock = await env.DB.prepare(
    "UPDATE upload_sessions SET status='completing' WHERE id=? AND user_id=? AND status='uploading'"
  ).bind(session.id,user.user_id).run();
  if (!lock.meta || lock.meta.changes !== 1) return response({ success: false, error: "این آپلود قبلاً در حال تکمیل یا بسته شده است." }, 409, ALLOWED_ORIGIN);
  try {
    const completed = await s3SignedRequest(env, "POST", session.object_key, [["uploadId", session.upload_id]], xml);
    const resultXml = await completed.text();
    if (!completed.ok || /<Error[ >]/.test(resultXml)) {
      await env.DB.prepare("UPDATE upload_sessions SET status='uploading' WHERE id=? AND status='completing'").bind(session.id).run();
      console.error("S3 multipart completion failed:", completed.status, resultXml.slice(0,1200));
      return response({
        success: false,
        error: "تکمیل فایل در فضای ذخیره‌سازی ناموفق بود.",
        storageStatus: completed.status,
        storageResponse: resultXml.slice(0,1200)
      }, 502, ALLOWED_ORIGIN);
    }
    const fileId = crypto.randomUUID();
    try {
      await env.DB.prepare(
        "INSERT INTO files (id,title,description,original_name,object_key,mime_type,file_size,category_id,uploaded_by,status,created_at) VALUES (?,?,?,?,?,?,?,?,?,'active',?)"
      ).bind(fileId,session.title,session.description,session.original_name,session.object_key,session.mime_type,session.file_size,session.category_id,user.user_id,new Date().toISOString()).run();
    } catch (dbError) {
      try { await s3SignedRequest(env, "DELETE", session.object_key); } catch {}
      await env.DB.prepare("UPDATE upload_sessions SET status='failed' WHERE id=?").bind(session.id).run();
      console.error("FILE METADATA INSERT ERROR:", dbError?.message || String(dbError));
      return response({ success: false, error: "ثبت مشخصات فایل ناموفق بود؛ فایل ذخیره‌شده پاک‌سازی شد." }, 409, ALLOWED_ORIGIN);
    }
    await env.DB.prepare("UPDATE upload_sessions SET status='completed' WHERE id=?").bind(session.id).run();
    return response({ success: true, fileId, message: "فایل با موفقیت ثبت شد." }, 201, ALLOWED_ORIGIN);
  } catch (error) {
    await env.DB.prepare("UPDATE upload_sessions SET status='uploading' WHERE id=? AND status='completing'").bind(session.id).run();
    console.error("UPLOAD COMPLETE ERROR:", error?.message || String(error));
    return response({ success: false, error: "خطا هنگام تکمیل آپلود." }, 500, ALLOWED_ORIGIN);
  }
}
async function handleUploadAbort(request, env, user) {
  const body = await readAdminJson(request, 4096);
  if (!body || typeof body.uploadSessionId !== "string") return response({ success: false, error: "درخواست نامعتبر است." }, 400, ALLOWED_ORIGIN);
  const session = await getOwnedUpload(env, body.uploadSessionId, user.user_id);
  if (!session) return response({ success: false, error: "جلسه آپلود معتبر یا فعال نیست." }, 404, ALLOWED_ORIGIN);
  const aborted = await s3SignedRequest(env, "DELETE", session.object_key, [["uploadId", session.upload_id]]);
  const xml = await aborted.text();
  if (!aborted.ok) {
    console.error("S3 abort failed:", aborted.status, xml.slice(0,300));
    return response({ success: false, error: "لغو آپلود در فضای ذخیره‌سازی ناموفق بود." }, 502, ALLOWED_ORIGIN);
  }
  await env.DB.prepare("UPDATE upload_sessions SET status='aborted' WHERE id=? AND status='uploading'").bind(session.id).run();
  return response({ success: true, message: "آپلود لغو شد." }, 200, ALLOWED_ORIGIN);
}

const ALLOWED_ORIGIN = "https://ffarhadd.github.io";
const SESSION_DAYS = 7;
const LOGIN_WINDOW_SECONDS = 15 * 60;
const LOGIN_MAX_FAILURES = 10;

function response(data, status = 200, origin = null, extraHeaders = {}) {
  const headers = new Headers({
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "Vary": "Origin",
    ...extraHeaders
  });
  if (origin === ALLOWED_ORIGIN) {
    headers.set("Access-Control-Allow-Origin", ALLOWED_ORIGIN);
  }
  return new Response(JSON.stringify(data), { status, headers });
}

function randomToken() {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function decodeStoredValue(value) {
  if (/^[0-9a-f]+$/i.test(value) && value.length % 2 === 0) {
    const out = new Uint8Array(value.length / 2);
    for (let i = 0; i < out.length; i++) out[i] = parseInt(value.slice(i * 2, i * 2 + 2), 16);
    return out;
  }
  const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
  const binary = atob(normalized + "=".repeat((4 - normalized.length % 4) % 4));
  return Uint8Array.from(binary, c => c.charCodeAt(0));
}

function safeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

async function readBodyLimited(request, maxBytes) {
  if (!request.body) return "";
  const reader = request.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        reader.cancel().catch(() => {});
        throw new Error("BODY_TOO_LARGE");
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
}

async function verifyPassword(password, storedHash) {
  try {
    const parts = String(storedHash || "").split("$");
    if (parts.length !== 5 || parts[0] !== "pbkdf2" || parts[1] !== "sha256") return false;
    const iterations = Number(parts[2]);
    if (!Number.isInteger(iterations) || iterations < 10000 || iterations > 1000000) return false;

    const salt = decodeStoredValue(parts[3]);
    const expected = decodeStoredValue(parts[4]);
    if (salt.length < 8 || expected.length !== 32) return false;

    const key = await crypto.subtle.importKey(
      "raw", encoder.encode(password), "PBKDF2", false, ["deriveBits"]
    );
    const derived = new Uint8Array(await crypto.subtle.deriveBits(
      { name: "PBKDF2", salt, iterations, hash: "SHA-256" }, key, 256
    ));
    return safeEqual(derived, expected);
  } catch {
    return false;
  }
}

async function getIpHash(request, env) {
  if (!env.LOGIN_RATE_LIMIT_SECRET || env.LOGIN_RATE_LIMIT_SECRET.length < 32) {
    throw new Error("LOGIN_RATE_LIMIT_SECRET is not configured");
  }
  const ip = request.headers.get("CF-Connecting-IP") || "unknown";
  return toHex(await hmac(encoder.encode(env.LOGIN_RATE_LIMIT_SECRET), ip));
}

async function authenticate(request, env) {
  const authorization = request.headers.get("Authorization") || "";
  const match = authorization.match(/^Bearer\s+([A-Za-z0-9_-]{40,})$/);
  if (!match) return null;

  const tokenHash = await sha256(match[1]);
  const now = new Date().toISOString();
  const row = await env.DB.prepare(
    `SELECT s.id AS session_id, s.user_id, u.username, u.display_name, u.role, u.status
     FROM sessions s
     JOIN users u ON u.id = s.user_id
     JOIN devices d ON d.user_id = s.user_id AND d.status = 'active'
     WHERE s.token_hash = ? AND s.revoked_at IS NULL
       AND s.expires_at > ? AND u.status = 'active'`
  ).bind(tokenHash, now).first();

  if (!row) return null;
  await env.DB.prepare(
    "UPDATE sessions SET last_seen_at = ? WHERE id = ?"
  ).bind(now, row.session_id).run();
  return row;
}


async function makePasswordHash(password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const key = await crypto.subtle.importKey("raw", encoder.encode(password), "PBKDF2", false, ["deriveBits"]);
  const derived = new Uint8Array(await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt, iterations: 100000, hash: "SHA-256" }, key, 256
  ));
  const encode = bytes => {
    let binary = "";
    for (const byte of bytes) binary += String.fromCharCode(byte);
    return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
  };
  return `pbkdf2$sha256$100000${encode(salt)}${encode(derived)}`;
}
async function readAdminJson(request, maxBytes = 8192) {
  try {
    const raw = await readBodyLimited(request, maxBytes);
    const body = JSON.parse(raw || "{}");
    return body && typeof body === "object" && !Array.isArray(body) ? body : null;
  } catch { return null; }
}
async function handleAdminUsers(request, env, user) {
  if (user.role !== "admin") return response({ success: false, error: "دسترسی غیرمجاز" }, 403, ALLOWED_ORIGIN);
  if (request.method === "GET") {
    const result = await env.DB.prepare("SELECT id, username, display_name, status, created_at FROM users WHERE role = 'friend' ORDER BY created_at DESC LIMIT 200").all();
    return response({ success: true, users: result.results || [] }, 200, ALLOWED_ORIGIN);
  }
  const body = await readAdminJson(request);
  if (!body) return response({ success: false, error: "درخواست نامعتبر است." }, 400, ALLOWED_ORIGIN);
  const action = new URL(request.url).pathname;
  if (action === "/admin/users") {
    const username = typeof body.username === "string" ? body.username.trim().toLowerCase() : "";
    const displayName = typeof body.displayName === "string" ? body.displayName.trim() : "";
    const password = typeof body.password === "string" ? body.password : "";
    if (!/^[a-z0-9_-]{3,32}$/.test(username) || !displayName || displayName.length > 80 || password.length < 10 || password.length > 128)
      return response({ success: false, error: "نام کاربری، نام نمایشی یا رمز عبور معتبر نیست. رمز باید حداقل ۱۰ نویسه باشد." }, 400, ALLOWED_ORIGIN);
    const id = crypto.randomUUID(), now = new Date().toISOString(), passwordHash = await makePasswordHash(password);
    try {
      await env.DB.prepare("INSERT INTO users (id, username, password_hash, display_name, status, role, created_at) VALUES (?, ?, ?, ?, 'active', 'friend', ?)").bind(id, username, passwordHash, displayName, now).run();
    } catch (error) {
      if (String(error?.message || "").toLowerCase().includes("unique")) return response({ success: false, error: "این نام کاربری قبلاً ثبت شده است." }, 409, ALLOWED_ORIGIN);
      throw error;
    }
    return response({ success: true, message: "حساب دوست ایجاد شد.", user: { id, username, displayName, status: "active" } }, 201, ALLOWED_ORIGIN);
  }
  if (action === "/admin/users/password") {
    const userId = typeof body.userId === "string" ? body.userId.trim() : "", password = typeof body.password === "string" ? body.password : "";
    if (!userId || userId.length > 64 || password.length < 10 || password.length > 128) return response({ success: false, error: "شناسه حساب یا رمز عبور معتبر نیست؛ رمز حداقل ۱۰ نویسه باشد." }, 400, ALLOWED_ORIGIN);
    const target = await env.DB.prepare("SELECT id FROM users WHERE id = ? AND role = 'friend'").bind(userId).first();
    if (!target) return response({ success: false, error: "حساب دوست پیدا نشد." }, 404, ALLOWED_ORIGIN);
    const hash = await makePasswordHash(password), now = new Date().toISOString();
    await env.DB.batch([
      env.DB.prepare("UPDATE users SET password_hash = ? WHERE id = ? AND role = 'friend'").bind(hash, userId),
      env.DB.prepare("UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL").bind(now, userId)
    ]);
    return response({ success: true, message: "رمز عبور تغییر کرد و نشست‌های قبلی باطل شدند." }, 200, ALLOWED_ORIGIN);
  }
  if (action === "/admin/users/status") {
    const userId = typeof body.userId === "string" ? body.userId.trim() : "", status = body.status;
    if (!userId || userId.length > 64 || !["active", "blocked"].includes(status)) return response({ success: false, error: "شناسه یا وضعیت حساب معتبر نیست." }, 400, ALLOWED_ORIGIN);
    const target = await env.DB.prepare("SELECT id FROM users WHERE id = ? AND role = 'friend'").bind(userId).first();
    if (!target) return response({ success: false, error: "حساب دوست پیدا نشد." }, 404, ALLOWED_ORIGIN);
    const now = new Date().toISOString();
    if (status === "blocked") await env.DB.batch([
      env.DB.prepare("UPDATE users SET status = 'blocked' WHERE id = ? AND role = 'friend'").bind(userId),
      env.DB.prepare("UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL").bind(now, userId)
    ]);
    else await env.DB.prepare("UPDATE users SET status = 'active' WHERE id = ? AND role = 'friend'").bind(userId).run();
    return response({ success: true, message: status === "blocked" ? "حساب دوست مسدود شد." : "حساب دوست فعال شد." }, 200, ALLOWED_ORIGIN);
  }
  return response({ success: false, error: "Not found" }, 404, ALLOWED_ORIGIN);
}

async function handleAdminDeviceResetDecision(request, env, user) {
  if (user.role !== "admin") {
    return response({ success: false, error: "دسترسی غیرمجاز" }, 403, ALLOWED_ORIGIN);
  }

  let body;
  try {
    const raw = await readBodyLimited(request, 4096);
    body = JSON.parse(raw || "{}");
  } catch (error) {
    const status = error?.message === "BODY_TOO_LARGE" ? 413 : 400;
    return response({ success: false, error: "درخواست نامعتبر است." }, status, ALLOWED_ORIGIN);
  }
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    return response({ success: false, error: "ساختار درخواست نامعتبر است." }, 400, ALLOWED_ORIGIN);
  }

  const requestId = typeof body.requestId === "string" ? body.requestId.trim() : "";
  const decision = body.decision;
  if (!requestId || requestId.length > 64 || !["approved", "rejected"].includes(decision)) {
    return response({ success: false, error: "شناسه یا تصمیم درخواست نامعتبر است." }, 400, ALLOWED_ORIGIN);
  }

  const reviewedAt = new Date().toISOString();
  const updateRequest = env.DB.prepare(
    `UPDATE device_reset_requests
     SET status = ?, reviewed_at = ?, reviewed_by = ?
     WHERE id = ? AND status = 'pending'`
  ).bind(decision, reviewedAt, user.user_id, requestId);

  let results;
  if (decision === "approved") {
    results = await env.DB.batch([
      updateRequest,
      env.DB.prepare(
        `UPDATE sessions SET revoked_at = ?
         WHERE user_id = (
           SELECT user_id FROM device_reset_requests
           WHERE id = ? AND status = 'approved'
             AND reviewed_at = ? AND reviewed_by = ?
         )`
      ).bind(reviewedAt, requestId, reviewedAt, user.user_id),
      env.DB.prepare(
        `UPDATE devices SET status = 'revoked', last_seen_at = ?
         WHERE user_id = (
           SELECT user_id FROM device_reset_requests
           WHERE id = ? AND status = 'approved'
             AND reviewed_at = ? AND reviewed_by = ?
         )`
      ).bind(reviewedAt, requestId, reviewedAt, user.user_id)
    ]);
  } else {
    results = await env.DB.batch([updateRequest]);
  }

  if (!results[0]?.meta || results[0].meta.changes !== 1) {
    return response({ success: false, error: "درخواست پیدا نشد یا قبلاً بررسی شده است." }, 409, ALLOWED_ORIGIN);
  }

  return response({
    success: true,
    status: decision,
    message: decision === "approved"
      ? "درخواست تأیید شد؛ نشست‌های قبلی باطل و اتصال دستگاه قبلی آزاد شد. دستگاه جدید هنگام ورود بعدی ثبت می‌شود."
      : "درخواست رد شد."
  }, 200, ALLOWED_ORIGIN);
}

async function handleAdminDeviceResetList(request, env, user) {
  if (user.role !== "admin") {
    return response({ success: false, error: "دسترسی غیرمجاز" }, 403, ALLOWED_ORIGIN);
  }

  const url = new URL(request.url);
  const requestedStatus = url.searchParams.get("status") || "pending";
  const allowedStatuses = ["pending", "approved", "rejected"];
  if (!allowedStatuses.includes(requestedStatus)) {
    return response({ success: false, error: "وضعیت درخواست نامعتبر است." }, 400, ALLOWED_ORIGIN);
  }

  const result = await env.DB.prepare(
    `SELECT r.id, r.user_id, u.username, u.display_name,
            r.reason, r.status, r.requested_at, r.reviewed_at, r.reviewed_by
     FROM device_reset_requests r
     JOIN users u ON u.id = r.user_id
     WHERE r.status = ?
     ORDER BY r.requested_at ASC
     LIMIT 100`
  ).bind(requestedStatus).all();

  return response({
    success: true,
    requests: result.results || []
  }, 200, ALLOWED_ORIGIN);
}

async function handleDeviceResetRequest(request, env, user) {
  let body;
  try {
    const raw = await readBodyLimited(request, 4096);
    body = JSON.parse(raw || "{}");
  } catch (error) {
    const status = error?.message === "BODY_TOO_LARGE" ? 413 : 400;
    return response({ success: false, error: "درخواست نامعتبر است." }, status, ALLOWED_ORIGIN);
  }
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    return response({ success: false, error: "ساختار درخواست نامعتبر است." }, 400, ALLOWED_ORIGIN);
  }

  const reason = typeof body.reason === "string" ? body.reason.trim() : "";
  if (reason.length < 5 || reason.length > 500) {
    return response({ success: false, error: "شرح درخواست باید بین ۵ تا ۵۰۰ نویسه باشد." }, 400, ALLOWED_ORIGIN);
  }
  if (user.role === "admin") {
    return response({ success: false, error: "مدیر نیازی به درخواست بازنشانی دستگاه ندارد." }, 403, ALLOWED_ORIGIN);
  }

  const now = new Date().toISOString();
  const result = await env.DB.prepare(
    `INSERT INTO device_reset_requests (id, user_id, reason, status, requested_at)
     SELECT ?, ?, ?, 'pending', ?
     WHERE NOT EXISTS (
       SELECT 1 FROM device_reset_requests
       WHERE user_id = ? AND status = 'pending'
     )`
  ).bind(crypto.randomUUID(), user.user_id, reason, now, user.user_id).run();

  if (!result.meta || result.meta.changes !== 1) {
    return response({ success: false, error: "برای این حساب یک درخواست در انتظار بررسی وجود دارد." }, 409, ALLOWED_ORIGIN);
  }
  return response({ success: true, message: "درخواست بازنشانی دستگاه ثبت شد و منتظر تأیید مدیر است." }, 201, ALLOWED_ORIGIN);
}

async function handleLogin(request, env) {
  let body;
  try {
    const contentLength = request.headers.get("Content-Length");
    if (contentLength !== null &&
        (!/^\d+$/.test(contentLength) || Number(contentLength) > 8192)) {
      return response({ success: false, error: "Request too large" }, 413, ALLOWED_ORIGIN);
    }

    const rawBody = await readBodyLimited(request, 8192);
    body = JSON.parse(rawBody);
    if (!body || typeof body !== "object" || Array.isArray(body)) {
      return response({ success: false, error: "Invalid JSON" }, 400, ALLOWED_ORIGIN);
    }
  } catch (error) {
    if (error?.message === "BODY_TOO_LARGE") {
      return response({ success: false, error: "Request too large" }, 413, ALLOWED_ORIGIN);
    }
    return response({ success: false, error: "Invalid JSON" }, 400, ALLOWED_ORIGIN);
  }

  const username = typeof body.username === "string" ? body.username.trim() : "";
  const password = typeof body.password === "string" ? body.password : "";
  const deviceToken = typeof body.deviceToken === "string" ? body.deviceToken : "";
  const deviceName = typeof body.deviceName === "string" ? body.deviceName.trim().slice(0, 100) : "Unknown device";

  if (!username || !password || deviceToken.length < 40 || deviceToken.length > 128) {
    return response({ success: false, error: "نام کاربری، رمز عبور یا شناسه دستگاه نامعتبر است." }, 400, ALLOWED_ORIGIN);
  }

  let ipHash;
  try {
    ipHash = await getIpHash(request, env);
  } catch (error) {
    console.error("LOGIN CONFIG ERROR:", error?.message);
    return response({ success: false, error: "Login service is not configured" }, 503, ALLOWED_ORIGIN);
  }

  const nowSeconds = Math.floor(Date.now() / 1000);
  const cutoff = nowSeconds - LOGIN_WINDOW_SECONDS;
  const attempts = await env.DB.prepare(
    "SELECT COUNT(*) AS total FROM login_attempts WHERE ip_hash = ? AND attempted_at > ? AND success = 0"
  ).bind(ipHash, cutoff).first();

  if ((attempts?.total || 0) >= LOGIN_MAX_FAILURES) {
    return response({ success: false, error: "تعداد تلاش‌ها بیش از حد مجاز است. ۱۵ دقیقه دیگر تلاش کنید." }, 429, ALLOWED_ORIGIN);
  }

  const user = await env.DB.prepare(
    "SELECT id, username, password_hash, display_name, status, role FROM users WHERE username = ?"
  ).bind(username).first();

  const passwordValid = user ? await verifyPassword(password, user.password_hash) : false;
  if (!user || !passwordValid || user.status !== "active") {
    await env.DB.prepare(
      "INSERT INTO login_attempts (id, ip_hash, attempted_at, success) VALUES (?, ?, ?, 0)"
    ).bind(crypto.randomUUID(), ipHash, nowSeconds).run();
    return response({ success: false, error: "نام کاربری یا رمز عبور نادرست است." }, 401, ALLOWED_ORIGIN);
  }

  const deviceHash = await sha256(deviceToken);
  const timestamp = new Date().toISOString();
  let device = await env.DB.prepare(
    "SELECT id, device_token_hash, status, last_seen_at FROM devices WHERE user_id = ?"
  ).bind(user.id).first();

  if (!device) {
    await env.DB.prepare(
      `INSERT OR IGNORE INTO devices
       (id, user_id, device_token_hash, device_name, status, registered_at, last_seen_at)
       VALUES (?, ?, ?, ?, 'active', ?, ?)`
    ).bind(crypto.randomUUID(), user.id, deviceHash, deviceName, timestamp, timestamp).run();

    device = await env.DB.prepare(
      "SELECT id, device_token_hash, status, last_seen_at FROM devices WHERE user_id = ?"
    ).bind(user.id).first();
  }

  if (device && device.status === "revoked") {
    const approvedReset = await env.DB.prepare(
      `SELECT id FROM device_reset_requests
       WHERE user_id = ? AND status = 'approved'
         AND reviewed_at = ? AND reviewed_by IS NOT NULL
       LIMIT 1`
    ).bind(user.id, device.last_seen_at).first();

    if (approvedReset) {
      const previousDeviceHash = decodeStoredValue(device.device_token_hash);
      const incomingDeviceHash = decodeStoredValue(deviceHash);
      if (safeEqual(previousDeviceHash, incomingDeviceHash)) {
        await env.DB.prepare(
          "INSERT INTO login_attempts (id, ip_hash, attempted_at, success) VALUES (?, ?, ?, 0)"
        ).bind(crypto.randomUUID(), ipHash, nowSeconds).run();
        return response({ success: false, error: "برای بازنشانی، باید از دستگاه جدیدی وارد شوید." }, 403, ALLOWED_ORIGIN);
      }

      await env.DB.prepare(
        `UPDATE devices
         SET device_token_hash = ?, device_name = ?, status = 'active',
             registered_at = ?, last_seen_at = ?
         WHERE id = ? AND status = 'revoked' AND last_seen_at = ?`
      ).bind(deviceHash, deviceName, timestamp, timestamp, device.id, device.last_seen_at).run();

      device = await env.DB.prepare(
        "SELECT id, device_token_hash, status, last_seen_at FROM devices WHERE user_id = ?"
      ).bind(user.id).first();
    }
  }

  if (!device || device.status !== "active" || !safeEqual(
    decodeStoredValue(device.device_token_hash), decodeStoredValue(deviceHash)
  )) {
    await env.DB.prepare(
      "INSERT INTO login_attempts (id, ip_hash, attempted_at, success) VALUES (?, ?, ?, 0)"
    ).bind(crypto.randomUUID(), ipHash, nowSeconds).run();
    return response({ success: false, error: "این حساب به دستگاه دیگری متصل است یا دستگاه آن غیرفعال شده است." }, 403, ALLOWED_ORIGIN);
  }

  const rawSessionToken = randomToken();
  const sessionHash = await sha256(rawSessionToken);
  const expiresAt = new Date(Date.now() + SESSION_DAYS * 86400000).toISOString();
  await env.DB.prepare(
    `INSERT INTO sessions
     (id, user_id, token_hash, created_at, expires_at, revoked_at, last_seen_at)
     VALUES (?, ?, ?, ?, ?, NULL, ?)`
  ).bind(crypto.randomUUID(), user.id, sessionHash, timestamp, expiresAt, timestamp).run();

  await env.DB.prepare(
    "INSERT INTO login_attempts (id, ip_hash, attempted_at, success) VALUES (?, ?, ?, 1)"
  ).bind(crypto.randomUUID(), ipHash, nowSeconds).run();

  // Occasional cleanup of old rate-limit records.
  await env.DB.prepare(
    "DELETE FROM login_attempts WHERE attempted_at < ?"
  ).bind(nowSeconds - 30 * 86400).run();

  return response({
    success: true,
    token: rawSessionToken,
    expiresAt,
    user: { username: user.username, displayName: user.display_name, role: user.role }
  }, 200, ALLOWED_ORIGIN);
}

export default {
  async fetch(request, env) {
    try {
      const url = new URL(request.url);
      const origin = request.headers.get("Origin");

      if (origin && origin !== ALLOWED_ORIGIN) {
        return response({ success: false, error: "Origin not allowed" }, 403);
      }

      if (request.method === "OPTIONS") {
        return new Response(null, {
          status: 204,
          headers: {
            "Access-Control-Allow-Origin": ALLOWED_ORIGIN,
            "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
            "Access-Control-Allow-Headers": "Content-Type, Authorization",
            "Access-Control-Max-Age": "86400",
            "Vary": "Origin"
          }
        });
      }

      if (url.pathname === "/health" && request.method === "GET") {
        const database = await env.DB.prepare(
          "SELECT 'Kolbeh Doostan' AS project, 'Connected' AS status"
        ).first();
        const storage = await checkFilebase(env);
        return response({
          success: database.status === "Connected" && storage.success,
          database,
          filebase: storage
        }, 200, origin);
      }


      if (["/uploads/start", "/uploads/part-url", "/uploads/complete", "/uploads/abort"].includes(url.pathname) && request.method === "POST") {
        const user = await authenticate(request, env);
        if (!user) return response({ success: false, error: "Unauthorized" }, 401, origin);
        if (url.pathname === "/uploads/start") return await handleUploadStart(request, env, user);
        if (url.pathname === "/uploads/part-url") return await handleUploadPartUrl(request, env, user);
        if (url.pathname === "/uploads/complete") return await handleUploadComplete(request, env, user);
        if (url.pathname === "/uploads/abort") return await handleUploadAbort(request, env, user);
      }

      if (url.pathname === "/auth/login" && request.method === "POST") {
        return await handleLogin(request, env);
      }

      if (["/admin/users", "/admin/users/password", "/admin/users/status"].includes(url.pathname) && ((url.pathname === "/admin/users" && ["GET", "POST"].includes(request.method)) || (url.pathname !== "/admin/users" && request.method === "POST"))) {
        const user = await authenticate(request, env);
        if (!user) return response({ success: false, error: "Unauthorized" }, 401, origin);
        return await handleAdminUsers(request, env, user);
      }

      if (url.pathname === "/admin/device-reset-requests/decision" && request.method === "POST") {
        const user = await authenticate(request, env);
        if (!user) return response({ success: false, error: "Unauthorized" }, 401, origin);
        return await handleAdminDeviceResetDecision(request, env, user);
      }

      if (url.pathname === "/admin/device-reset-requests" && request.method === "GET") {
        const user = await authenticate(request, env);
        if (!user) return response({ success: false, error: "Unauthorized" }, 401, origin);
        return await handleAdminDeviceResetList(request, env, user);
      }

      if (url.pathname === "/device-reset/request" && request.method === "POST") {
        const user = await authenticate(request, env);
        if (!user) return response({ success: false, error: "Unauthorized" }, 401, origin);
        return await handleDeviceResetRequest(request, env, user);
      }

      if (url.pathname === "/auth/me" && request.method === "GET") {
        const user = await authenticate(request, env);
        if (!user) return response({ success: false, error: "Unauthorized" }, 401, origin);
        return response({
          success: true,
          user: {
            username: user.username,
            displayName: user.display_name,
            role: user.role
          }
        }, 200, origin);
      }

      if (url.pathname === "/auth/logout" && request.method === "POST") {
        const user = await authenticate(request, env);
        if (!user) return response({ success: false, error: "Unauthorized" }, 401, origin);
        const token = request.headers.get("Authorization").replace(/^Bearer\s+/i, "");
        await env.DB.prepare(
          "UPDATE sessions SET revoked_at = ? WHERE token_hash = ? AND revoked_at IS NULL"
        ).bind(new Date().toISOString(), await sha256(token)).run();
        return response({ success: true }, 200, origin);
      }

      return response({ success: false, error: "Not found" }, 404, origin);
    } catch (error) {
      console.error("WORKER ERROR:", error?.stack || error?.message || String(error));
      return response({ success: false, error: "Internal server error" }, 500,
        request.headers.get("Origin") === ALLOWED_ORIGIN ? ALLOWED_ORIGIN : null);
    }
  }
};
