const { SESClient, SendEmailCommand } = require("@aws-sdk/client-ses");
const https = require('https');
const zlib = require('zlib');

const sesClient = new SESClient({ region: process.env.AWS_REGION || "us-east-1" });

const BREAKGLASS_PREFIX = "breakglass_";

// ── Config (set these as Lambda environment variables) ────────────────────────
const SLACK_WEBHOOK_URL     = process.env.SLACK_WEBHOOK_URL;     // https://hooks.slack.com/services/xxx/yyy/zzz
const SES_SOURCE_EMAIL      = process.env.SES_SOURCE_EMAIL;      // e.g. noreply@yourcompany.com
const SES_DESTINATION_EMAIL = process.env.SES_DESTINATION_EMAIL; // e.g. security@yourcompany.com

exports.handler = async function(event) {
  console.log("=== BREAKGLASS ALERT START ===");

  try {
    const payload = Buffer.from(event.awslogs.data, 'base64');
    const decompressed = zlib.gunzipSync(payload);
    const parsed = JSON.parse(decompressed.toString('utf8'));

    for (const record of parsed.logEvents) {
      try {
        const cloudtrailEvent = JSON.parse(record.message);

        if (cloudtrailEvent.eventName === "ConsoleLogin") {
          const userArn = cloudtrailEvent.userIdentity?.arn || "";

          if (userArn.includes(BREAKGLASS_PREFIX)) {
            await sendBreakglassAlert(cloudtrailEvent, userArn);
          }
        }
      } catch (e) {
        console.log("Parse error:", e.message);
      }
    }
  } catch (error) {
    console.error("Subscription error:", error);
  }

  return { statusCode: 200, body: "OK" };
};

async function sendBreakglassAlert(event, userArn) {
  const username   = userArn.split("/").pop();
  const ip_address = event.sourceIPAddress || "N/A";
  const action     = event.eventName       || "N/A";
  const service    = event.eventSource     || "N/A";
  const time       = event.eventTime       || "N/A";
  const eventId    = event.eventID         || "N/A";
  const region     = event.awsRegion       || "N/A";

  console.log(`🚨 BREAKGLASS DETECTED: ${username} (${ip_address})`);

  // ── Email alert ───────────────────────────────────────────────────────────
  const subject = `BREAK GLASS ALERT: ${username}`;
  const body =
`🚨 BREAK GLASS ACCOUNT ALERT 🚨

User:       ${username}
Full ARN:   ${userArn}
Action:     ${action}
Service:    ${service}
IP Address: ${ip_address}
Time:       ${time}
Event ID:   ${eventId}
AWS Region: ${region}`;

  const emailCommand = new SendEmailCommand({
    Source:      SES_SOURCE_EMAIL,
    Destination: { ToAddresses: [SES_DESTINATION_EMAIL] },
    Message: {
      Subject: { Charset: "UTF-8", Data: subject },
      Body:    { Text: { Charset: "UTF-8", Data: body } }
    }
  });

  await sesClient.send(emailCommand);
  console.log(`✅ EMAIL SENT: ${username}`);

  // ── Slack alert ───────────────────────────────────────────────────────────
  const slackMessage = {
    text: `🚨 *BREAK GLASS ACCOUNT ALERT* 🚨`,
    attachments: [
      {
        color: "#d73a49",
        fields: [
          { title: "User",       value: username,   short: true  },
          { title: "IP Address", value: ip_address, short: true  },
          { title: "Action",     value: action,     short: true  },
          { title: "Service",    value: service,    short: true  },
          { title: "Time",       value: time,       short: false },
          { title: "Event ID",   value: eventId,    short: false },
          { title: "AWS Region", value: region,     short: true  },
          { title: "Full ARN",   value: userArn,    short: false }
        ]
      }
    ]
  };

  const webhookPath = SLACK_WEBHOOK_URL.match(/\/services\/(.*)$/)[1];

  const slackOptions = {
    hostname: 'hooks.slack.com',
    port: 443,
    path: `/services/${webhookPath}`,
    method: 'POST',
    headers: {
      'Content-Type':   'application/json',
      'Content-Length': Buffer.byteLength(JSON.stringify(slackMessage))
    }
  };

  return new Promise((resolve) => {
    const req = https.request(slackOptions, (res) => {
      let data = '';
      res.on('data', chunk => data += chunk);
      res.on('end', () => {
        console.log(`Slack: ${res.statusCode} - ${data}`);
        resolve();
      });
    });

    req.on('error', (e) => {
      console.error('Slack ERROR:', e.message);
      resolve();
    });

    req.write(JSON.stringify(slackMessage));
    req.end();
  });
}
