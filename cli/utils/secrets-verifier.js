/**
 * Secrets Verifier
 * =================
 *
 * Checks if leaked secrets are still active by probing provider APIs.
 * Only makes safe, read-only API calls (e.g., account info endpoints).
 *
 * USAGE:
 *   const verifier = new SecretsVerifier();
 *   const results = await verifier.verify(findings);
 */

import fs from 'fs';
import { createHash, createHmac } from 'crypto';
import { resolveProjectFile } from '../core/fs.js';

// =============================================================================
// PROVIDER PROBES
// =============================================================================

/**
 * SigV4-sign a GET request (used for AWS STS). Pure crypto, no SDK.
 */
function sigv4Headers(accessKeyId, secretKey, { region = 'us-east-1', service = 'sts', host = 'sts.amazonaws.com' } = {}) {
  const now = new Date();
  const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, '');
  const dateStamp = amzDate.slice(0, 8);
  const signedPayload = createHash('sha256').update('', 'utf8').digest('hex');
  const canonicalHeaders = `host:${host}\nx-amz-date:${amzDate}\n`;
  const canonicalRequest = `GET\n/\nAction=GetCallerIdentity&Version=2011-06-15\n${canonicalHeaders}\nhost;x-amz-date\n${signedPayload}`;
  const scope = `${dateStamp}/${region}/${service}/aws4_request`;
  const stringToSign = `AWS4-HMAC-SHA256\n${amzDate}\n${scope}\n${createHash('sha256').update(canonicalRequest).digest('hex')}`;
  const hmac = (key, data) => createHmac('sha256', key).update(data).digest();
  const kSigning = hmac(hmac(hmac(hmac('AWS4' + secretKey, dateStamp), region), service), 'aws4_request');
  const signature = createHmac('sha256', kSigning).update(stringToSign).digest('hex');
  return {
    'x-amz-date': amzDate,
    Authorization: `AWS4-HMAC-SHA256 Credential=${accessKeyId}/${scope}, SignedHeaders=host;x-amz-date, Signature=${signature}`,
  };
}

/**
 * Each probe defines how to test if a specific type of key is active.
 * All probes use read-only GET endpoints — no side effects.
 */
const PROBES = {
  // GitHub tokens
  GITHUB_TOKEN: {
    label: 'GitHub',
    test: async (token) => {
      const res = await safeFetch('https://api.github.com/user', {
        headers: { Authorization: `token ${token}`, 'User-Agent': 'praxis-verifier' },
      });
      if (res.status === 200) {
        const data = await res.json();
        return { active: true, info: `Authenticated as: ${data.login}` };
      }
      return { active: false };
    },
  },
  GITHUB_PAT: { label: 'GitHub PAT', test: (t) => PROBES.GITHUB_TOKEN.test(t) },

  // OpenAI
  OPENAI_API_KEY: {
    label: 'OpenAI',
    test: async (token) => {
      const res = await safeFetch('https://api.openai.com/v1/models', {
        headers: { Authorization: `Bearer ${token}` },
      });
      return { active: res.status === 200 };
    },
  },

  // Anthropic
  ANTHROPIC_API_KEY: {
    label: 'Anthropic',
    test: async (token) => {
      const res = await safeFetch('https://api.anthropic.com/v1/messages', {
        method: 'POST',
        headers: {
          'x-api-key': token,
          'anthropic-version': '2023-06-01',
          'content-type': 'application/json',
        },
        // Send minimal invalid request — 400 means key is valid, 401 means invalid
        body: JSON.stringify({ model: 'x', max_tokens: 1, messages: [] }),
      });
      // 400 = valid key, bad request; 401 = invalid key
      return { active: res.status !== 401 && res.status !== 403 };
    },
  },

  // Stripe
  STRIPE_LIVE_KEY: {
    label: 'Stripe',
    test: async (token) => {
      const res = await safeFetch('https://api.stripe.com/v1/balance', {
        headers: { Authorization: `Bearer ${token}` },
      });
      return { active: res.status === 200 };
    },
  },
  STRIPE_SECRET_KEY: { label: 'Stripe', test: (t) => PROBES.STRIPE_LIVE_KEY.test(t) },

  // AWS — verifiable only as a pair (access key + secret). With the secret
  // co-located (same file/finding group), probe STS GetCallerIdentity with a
  // SigV4-signed read-only request. Without it: explicitly unverifiable.
  AWS_ACCESS_KEY: {
    label: 'AWS',
    test: async (token, pair) => {
      if (!pair?.awsSecret) {
        return { active: null, unverifiable: true, info: 'AWS access key found without its secret key — cannot verify (pair required)' };
      }
      const res = await safeFetch('https://sts.amazonaws.com/?Action=GetCallerIdentity&Version=2011-06-15', {
        headers: sigv4Headers(token, pair.awsSecret),
      });
      return { active: res.status === 200 };
    },
  },

  // Slack
  SLACK_TOKEN: {
    label: 'Slack',
    test: async (token) => {
      const res = await safeFetch(`https://slack.com/api/auth.test?token=${encodeURIComponent(token)}`);
      if (res.status === 200) {
        const data = await res.json();
        return { active: data.ok === true, info: data.ok ? `Team: ${data.team}` : undefined };
      }
      return { active: false };
    },
  },
  SLACK_WEBHOOK: {
    label: 'Slack Webhook',
    test: async () => {
      // Don't probe webhooks — they'd send a message
      return { active: null, unverifiable: true, info: 'Webhook verification skipped (would send message)' };
    },
  },

  // Sendgrid
  SENDGRID_API_KEY: {
    label: 'SendGrid',
    test: async (token) => {
      const res = await safeFetch('https://api.sendgrid.com/v3/user/profile', {
        headers: { Authorization: `Bearer ${token}` },
      });
      return { active: res.status === 200 };
    },
  },

  // Twilio — verifiable only as SID+token pair (basic auth against the
  // read-only Accounts list). Lone auth token: explicitly unverifiable.
  TWILIO_AUTH_TOKEN: {
    label: 'Twilio',
    test: async (token, pair) => {
      if (!pair?.twilioSid) {
        return { active: null, unverifiable: true, info: 'Twilio auth token found without its Account SID — cannot verify (pair required)' };
      }
      const basic = Buffer.from(`${pair.twilioSid}:${token}`).toString('base64');
      const res = await safeFetch('https://api.twilio.com/2010-04-01/Accounts.json', {
        headers: { Authorization: `Basic ${basic}` },
      });
      return { active: res.status === 200 };
    },
  },

  // NPM
  NPM_TOKEN: {
    label: 'npm',
    test: async (token) => {
      const res = await safeFetch('https://registry.npmjs.org/-/whoami', {
        headers: { Authorization: `Bearer ${token}` },
      });
      if (res.status === 200) {
        const data = await res.json();
        return { active: true, info: `Authenticated as: ${data.username}` };
      }
      return { active: false };
    },
  },
};

// =============================================================================
// SAFE FETCH
// =============================================================================

async function safeFetch(url, options = {}) {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 5000);

  try {
    return await fetch(url, { ...options, signal: controller.signal }); // praxis-ignore SSRF_USER_URL_FETCH — provider API endpoint for liveness check
  } catch {
    return { status: 0, json: async () => ({}), text: async () => '' };
  } finally {
    clearTimeout(timeout);
  }
}

// =============================================================================
// SECRETS VERIFIER
// =============================================================================

export class SecretsVerifier {
  /**
   * Verify an array of secret findings.
   * Only probes findings that have a matching provider probe.
   *
   * @param {object[]} findings — Secret findings with rule and matched fields
   * @returns {Promise<object[]>} — Findings with verifyResult attached
   */
  async verify(findings, rootPath = null) {
    const secretFindings = findings.filter(
      f => f.category === 'secrets' || f.category === 'secret'
    );

    const results = [];

    for (const finding of secretFindings) {
      const probe = this._findProbe(finding.rule || '');
      if (!probe) {
        const result = { active: null, status: 'unsupported', info: 'No probe available' };
        finding.verifyResult = result;
        results.push({ finding, result });
        continue;
      }

      // Extract the actual secret value from the match
      const secret = this._extractSecret(finding.matched);
      if (!secret) {
        const result = { active: null, status: 'unknown', info: 'Could not extract key value' };
        finding.verifyResult = result;
        results.push({ finding, result });
        continue;
      }

      try {
        const pair = this._buildPairContext(finding, secret, secretFindings, rootPath);
        const result = await probe.test(secret, pair);
        finding.verifyResult = {
          active: result.active,
          status: result.status || (result.unverifiable ? 'unverifiable' : result.active === true ? 'active' : result.active === false ? 'inactive' : 'unknown'),
          provider: probe.label,
          info: result.info || (result.active ? 'Key is ACTIVE — rotate immediately' : 'Key is inactive or revoked'),
        };
        results.push({ finding, result: finding.verifyResult });
      } catch {
        finding.verifyResult = { active: null, status: 'error', provider: probe.label, info: 'Verification failed' };
        results.push({ finding, result: finding.verifyResult });
      }
    }

    return results;
  }

  /**
   * Build pair context for providers that need two co-located values
   * (AWS secret key for an access key; Twilio SID for an auth token).
   * Sources, in order: the finding's own match + code context, other secret
   * findings in the same file, and (when rootPath is given) the source lines
   * around the finding — the usual place the pair half lives.
   */
  _buildPairContext(finding, secretValue, secretFindings, rootPath) {
    const texts = [finding.matched || '', ...(finding.codeContext || []).map(c => c.text || '')];
    for (const f of secretFindings) {
      if (f.file === finding.file) texts.push(f.matched || '');
    }
    if (rootPath && finding.file && finding.line) {
      try {
        const abs = resolveProjectFile(rootPath, finding.file);
        if (fs.existsSync(abs) && fs.statSync(abs).isFile()) {
          const lines = fs.readFileSync(abs, 'utf-8').split('\n');
          texts.push(lines.slice(Math.max(0, finding.line - 6), finding.line + 15).join('\n'));
        }
      } catch { /* pair search is best-effort */ }
    }
    const joined = texts.join('\n');
    const awsCandidates = joined.match(/(?<![A-Za-z0-9/+=])[A-Za-z0-9/+=]{40}(?![A-Za-z0-9/+=])/g) || [];
    const awsSecret = awsCandidates.find(c => c !== secretValue) || null;
    const sidMatch = joined.match(/\bAC[0-9a-f]{32}\b/);
    return { awsSecret, twilioSid: sidMatch ? sidMatch[0] : null };
  }

  /**
   * Find the probe for a given rule name.
   */
  _findProbe(rule) {
    // Direct match
    if (PROBES[rule]) return PROBES[rule];

    // Partial match (rule may have extra suffixes)
    for (const [key, probe] of Object.entries(PROBES)) {
      if (rule.includes(key) || key.includes(rule)) return probe;
    }
    return null;
  }

  /**
   * Extract the secret value from a regex match.
   * Matches typically look like: API_KEY="sk-1234..." or token: 'ghp_...'
   */
  _extractSecret(matched) {
    if (!matched) return null;

    // Try to extract quoted value
    const quoted = matched.match(/['"]([^'"]{8,})['"]$/);
    if (quoted) return quoted[1];

    // Try to extract after = or :
    const assigned = matched.match(/[=:]\s*['"]?([a-zA-Z0-9_\-./+]{8,})['"]?$/);
    if (assigned) return assigned[1];

    // If the match itself looks like a token, use it
    if (/^[a-zA-Z0-9_-]{20,}$/.test(matched)) return matched;

    return null;
  }
}

export default SecretsVerifier;
