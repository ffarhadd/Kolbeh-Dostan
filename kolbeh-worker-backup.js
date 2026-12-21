
const encoder = new TextEncoder();

function toHex(buffer) {
  return Array.from(new Uint8Array(buffer))
    .map(b => b.toString(16).padStart(2, "0"))
    .join("");
}

async function sha256(value) {
  return toHex(
    await crypto.subtle.digest(
      "SHA-256",
      typeof value === "string" ? encoder.encode(value) : value
    )
  );
}

async function hmac(key, value) {
  const cryptoKey = await crypto.subtle.importKey(
    "raw",
    key,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );

  return new Uint8Array(
    await crypto.subtle.sign(
      "HMAC",
      cryptoKey,
      encoder.encode(value)
    )
  );
}

async function getSigningKey(secret, date, region) {
  const kDate = await hmac(
    encoder.encode("AWS4" + secret),
    date
  );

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
      return {
        success: false,
        error: "Filebase configuration is incomplete"
      };
    }

    const url = new URL(endpoint);
    const now = new Date();

    const date = now.toISOString()
      .replace(/[:-]|\.\d{3}/g, "");

    const dateStamp = date.slice(0, 8);

    const payloadHash = await sha256("");

    const canonicalUri = `/${bucket}`;

    const canonicalHeaders =
      `host:${url.host}\n` +
      `x-amz-content-sha256:${payloadHash}\n` +
      `x-amz-date:${date}\n`;

    const signedHeaders =
      "host;x-amz-content-sha256;x-amz-date";

    const canonicalRequest = [
      "HEAD",
      canonicalUri,
      "",
      canonicalHeaders,
      signedHeaders,
      payloadHash
    ].join("\n");

    const credentialScope =
      `${dateStamp}/${region}/s3/aws4_request`;

    const stringToSign = [
      "AWS4-HMAC-SHA256",
      date,
      credentialScope,
      await sha256(canonicalRequest)
    ].join("\n");

    const signingKey = await getSigningKey(
      secretKey,
      dateStamp,
      region
    );

    const signature = toHex(
      await crypto.subtle.sign(
        "HMAC",
        await crypto.subtle.importKey(
          "raw",
          signingKey,
          { name: "HMAC", hash: "SHA-256" },
          false,
          ["sign"]
        ),
        encoder.encode(stringToSign)
      )
    );

    const authorization =
      `AWS4-HMAC-SHA256 Credential=${accessKey}/${credentialScope}, ` +
      `SignedHeaders=${signedHeaders}, Signature=${signature}`;

    const response = await fetch(
      `${url.origin}${canonicalUri}`,
      {
        method: "HEAD",
        headers: {
          "x-amz-date": date,
          "x-amz-content-sha256": payloadHash,
          "Authorization": authorization
        }
      }
    );

    return {
      success: response.status >= 200 && response.status < 300,
      http_status: response.status
    };

  } catch (error) {
    console.error("FILEBASE ERROR:", error?.stack || error?.message);

    return {
      success: false,
      error: "Filebase connection failed"
    };
  }
}

export default {
  async fetch(request, env) {
    try {
      const url = new URL(request.url);

      if (
        url.pathname === "/health" &&
        request.method === "GET"
      ) {
        const database = await env.DB.prepare(
          "SELECT 'Kolbeh Doostan' AS project, 'Connected' AS status"
        ).first();

        const storage = await checkFilebase(env);

        return Response.json({
          success:
            database.status === "Connected" &&
            storage.success,
          database,
          filebase: storage
        });
      }

      return Response.json(
        {
          success: false,
          error: "Not found"
        },
        { status: 404 }
      );

    } catch (error) {
      console.error(
        "WORKER ERROR:",
        error?.stack || error?.message || String(error)
      );

      return Response.json(
        {
          success: false,
          error: "Internal server error"
        },
        { status: 500 }
      );
    }
  }
};
