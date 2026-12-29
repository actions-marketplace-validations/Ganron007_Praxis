import fs from 'fs';
import path from 'path';

/**
 * Secret Detection Patterns
 * =========================
 *
 * These regex patterns detect common secret formats.
 * Canonical rule schema (CODE-06) — same shape as agent rule tables:
 *   - rule: Stable identifier (human-readable label, kept byte-identical
 *     to the pre-canonical `name` so finding identities do not churn)
 *   - title: Human-readable label
 *   - regex: Regular expression (RegExp instance)
 *   - severity: 'critical' | 'high' | 'medium' | 'low' | 'info'
 *   - description: Why this matters
 *
 * MAINTENANCE NOTES:
 * - Patterns should have low false-positive rates
 * - Only include patterns with SPECIFIC PREFIXES to avoid noise
 * - Test new patterns against real codebases before adding
 * - Order doesn't matter (all patterns are checked)
 *
 * v1.2.0 - Added 40+ new patterns for 2025-2026 services
 */

export const SECRET_PATTERNS = [
  // =========================================================================
  // CRITICAL: These are almost always real secrets
  // =========================================================================
  {
    rule: 'AWS Access Key ID',
    title: 'AWS Access Key ID',
    regex: /AKIA[0-9A-Z]{16}/g,
    severity: 'critical',
    description: 'AWS Access Keys can access your entire AWS account. Rotate immediately if exposed.'
  },
  {
    rule: 'AWS Secret Access Key',
    title: 'AWS Secret Access Key',
    regex: /(?:aws_secret_access_key|aws_secret_key)[\s]*[=:][\s]*["']?([A-Za-z0-9/+=]{40})["']?/gi,
    severity: 'critical',
    description: 'AWS Secret Keys paired with Access Keys grant full AWS access.'
  },
  {
    rule: 'GitHub Personal Access Token',
    title: 'GitHub Personal Access Token',
    regex: /ghp_[a-zA-Z0-9]{36}/g,
    severity: 'critical',
    description: 'GitHub PATs can access repositories, create commits, and manage settings.'
  },
  {
    rule: 'GitHub OAuth Token',
    title: 'GitHub OAuth Token',
    regex: /gho_[a-zA-Z0-9]{36}/g,
    severity: 'critical',
    description: 'GitHub OAuth tokens grant authorized application access.'
  },
  {
    rule: 'GitHub App Token',
    title: 'GitHub App Token',
    regex: /ghu_[a-zA-Z0-9]{36}|ghs_[a-zA-Z0-9]{36}/g,
    severity: 'critical',
    description: 'GitHub App tokens have installation-level access to repositories.'
  },
  {
    rule: 'GitHub Fine-Grained PAT',
    title: 'GitHub Fine-Grained PAT',
    regex: /github_pat_[a-zA-Z0-9]{22}_[a-zA-Z0-9]{59}/g,
    severity: 'critical',
    description: 'GitHub fine-grained PATs can access repositories with scoped permissions.'
  },
  {
    rule: 'Stripe Live Secret Key',
    title: 'Stripe Live Secret Key',
    regex: /sk_live_[a-zA-Z0-9]{24,}/g,
    severity: 'critical',
    description: 'Stripe live keys can process real payments and access customer data.'
  },
  {
    rule: 'Private Key Block',
    title: 'Private Key Block',
    regex: /-----BEGIN\s+(RSA\s+|EC\s+|DSA\s+|OPENSSH\s+)?PRIVATE\s+KEY-----/g,
    severity: 'critical',
    description: 'Private keys enable impersonation and decryption. Never commit these.'
  },
  {
    rule: 'PlanetScale Password',
    title: 'PlanetScale Password',
    regex: /pscale_pw_[a-zA-Z0-9_-]{32,}/g,
    severity: 'critical',
    description: 'PlanetScale passwords grant database access. Keep in environment variables.'
  },
  {
    rule: 'PlanetScale OAuth Token',
    title: 'PlanetScale OAuth Token',
    regex: /pscale_oauth_[a-zA-Z0-9_-]{32,}/g,
    severity: 'critical',
    description: 'PlanetScale OAuth tokens can manage your database branches and schema.'
  },
  {
    rule: 'Clerk Secret Key',
    title: 'Clerk Secret Key',
    regex: /sk_live_[a-zA-Z0-9]{27,}/g,
    severity: 'critical',
    description: 'Clerk secret keys grant full access to your auth system. Never expose in frontend.'
  },
  {
    rule: 'Doppler Service Token',
    title: 'Doppler Service Token',
    regex: /dp\.st\.[a-zA-Z0-9_-]+\.[a-zA-Z0-9]{32,}/g,
    severity: 'critical',
    description: 'Doppler service tokens grant access to your secrets. Ironic if leaked!'
  },
  {
    rule: 'HashiCorp Vault Token',
    title: 'HashiCorp Vault Token',
    regex: /hvs\.[a-zA-Z0-9_-]{24,}/g,
    severity: 'critical',
    description: 'HashiCorp Vault tokens grant access to your secrets.'
  },
  {
    rule: 'Neon Database Connection String',
    title: 'Neon Database Connection String',
    regex: /postgres(ql)?:\/\/[^:]+:[^@]+@[^.]+\.neon\.tech/g,
    severity: 'critical',
    description: 'Neon Postgres connection strings contain database credentials.'
  },
  {
    rule: 'MongoDB Atlas Connection String',
    title: 'MongoDB Atlas Connection String',
    regex: /mongodb(\+srv)?:\/\/[^:]+:[^@]+@[^.]+\.mongodb\.net/g,
    severity: 'critical',
    description: 'MongoDB Atlas connection strings contain database credentials.'
  },

  // =========================================================================
  // HIGH: AI/ML Provider Keys (2025-2026)
  // =========================================================================
  {
    rule: 'OpenAI API Key',
    title: 'OpenAI API Key',
    regex: /sk-[a-zA-Z0-9]{20,}/g,
    severity: 'high',
    description: 'OpenAI keys can rack up API charges and access your usage history.'
  },
  {
    rule: 'OpenAI Project Key',
    title: 'OpenAI Project Key',
    regex: /sk-proj-[a-zA-Z0-9_-]{48,}/g,
    severity: 'high',
    description: 'OpenAI project keys grant access to specific project resources.'
  },
  {
    rule: 'Anthropic API Key',
    title: 'Anthropic API Key',
    regex: /sk-ant-[a-zA-Z0-9_-]{32,}/g,
    severity: 'high',
    description: 'Anthropic API keys grant access to Claude and your usage quota.'
  },
  {
    rule: 'Google AI (Gemini) API Key',
    title: 'Google AI (Gemini) API Key',
    regex: /AIzaSy[a-zA-Z0-9_-]{33}/g,
    severity: 'high',
    description: 'Google AI API keys grant access to Gemini and other Google AI services.'
  },
  {
    rule: 'Replicate API Token',
    title: 'Replicate API Token',
    regex: /r8_[a-zA-Z0-9]{37}/g,
    severity: 'high',
    description: 'Replicate tokens can run AI models and incur charges on your account.'
  },
  {
    rule: 'Hugging Face Token',
    title: 'Hugging Face Token',
    regex: /hf_[a-zA-Z0-9]{34}/g,
    severity: 'high',
    description: 'Hugging Face tokens grant access to models, datasets, and Inference API.'
  },
  {
    rule: 'Perplexity API Key',
    title: 'Perplexity API Key',
    regex: /pplx-[a-f0-9]{48}/g,
    severity: 'high',
    description: 'Perplexity API keys can access their search-augmented AI models.'
  },
  {
    rule: 'Groq API Key',
    title: 'Groq API Key',
    regex: /gsk_[a-zA-Z0-9]{52}/g,
    severity: 'high',
    description: 'Groq API keys provide access to fast LLM inference.'
  },
  {
    rule: 'Cohere API Key',
    title: 'Cohere API Key',
    regex: /(?:cohere|COHERE)[_-]?(?:api[_-]?)?key["']?\s*[:=]\s*["']?([a-zA-Z0-9]{40})["']?/gi,
    severity: 'high',
    description: 'Cohere API keys grant access to their NLP models.'
  },
  {
    rule: 'Mistral API Key',
    title: 'Mistral API Key',
    regex: /(?:mistral|MISTRAL)[_-]?(?:api[_-]?)?key["']?\s*[:=]\s*["']?([a-zA-Z0-9]{32})["']?/gi,
    severity: 'high',
    description: 'Mistral AI API keys can access their language models.'
  },
  {
    rule: 'Together AI API Key',
    title: 'Together AI API Key',
    regex: /(?:together|TOGETHER)[_-]?(?:api[_-]?)?key["']?\s*[:=]\s*["']?([a-f0-9]{64})["']?/gi,
    severity: 'high',
    description: 'Together AI keys grant access to open-source model hosting.'
  },

  // =========================================================================
  // HIGH: Communication & Messaging
  // =========================================================================
  {
    rule: 'Slack Token',
    title: 'Slack Token',
    regex: /xox[baprs]-[0-9]{10,13}-[0-9]{10,13}[a-zA-Z0-9-]*/g,
    severity: 'high',
    description: 'Slack tokens can read messages, post content, and access workspace data.'
  },
  {
    rule: 'Slack Webhook',
    title: 'Slack Webhook',
    regex: /https:\/\/hooks\.slack\.com\/services\/T[a-zA-Z0-9_]+\/B[a-zA-Z0-9_]+\/[a-zA-Z0-9_]+/g,
    severity: 'high',
    description: 'Slack webhooks allow posting messages to channels.'
  },
  {
    rule: 'Discord Webhook',
    title: 'Discord Webhook',
    regex: /https:\/\/discord(?:app)?\.com\/api\/webhooks\/[0-9]+\/[a-zA-Z0-9_-]+/g,
    severity: 'high',
    description: 'Discord webhooks allow posting messages to channels.'
  },
  {
    rule: 'Discord Bot Token',
    title: 'Discord Bot Token',
    regex: /[MN][A-Za-z\d]{23,}\.[\w-]{6}\.[\w-]{27}/g,
    severity: 'high',
    description: 'Discord bot tokens grant full control over your bot.'
  },
  {
    rule: 'Telegram Bot Token',
    title: 'Telegram Bot Token',
    regex: /[0-9]{8,10}:[a-zA-Z0-9_-]{35}/g,
    severity: 'high',
    description: 'Telegram bot tokens grant full control over your bot.'
  },

  // =========================================================================
  // HIGH: Email Services
  // =========================================================================
  {
    rule: 'SendGrid API Key',
    title: 'SendGrid API Key',
    regex: /SG\.[a-zA-Z0-9_-]{22}\.[a-zA-Z0-9_-]{43}/g,
    severity: 'high',
    description: 'SendGrid keys can send emails from your account.'
  },
  {
    rule: 'Mailgun API Key',
    title: 'Mailgun API Key',
    regex: /key-[a-zA-Z0-9]{32}/g,
    severity: 'high',
    description: 'Mailgun keys can send emails and access logs.'
  },
  {
    rule: 'Resend API Key',
    title: 'Resend API Key',
    regex: /re_[a-zA-Z0-9]{32,}/g,
    severity: 'high',
    description: 'Resend API keys can send emails from your account and access logs.'
  },
  {
    rule: 'Postmark Server Token',
    title: 'Postmark Server Token',
    regex: /(?:postmark|POSTMARK)[_-]?(?:server[_-]?)?token["']?\s*[:=]\s*["']?([a-f0-9-]{36})["']?/gi,
    severity: 'high',
    description: 'Postmark tokens can send emails from your account.'
  },
  {
    rule: 'Mailchimp API Key',
    title: 'Mailchimp API Key',
    regex: /[a-f0-9]{32}-us[0-9]{1,2}/g,
    severity: 'high',
    description: 'Mailchimp API keys can access your audience and send campaigns.'
  },

  // =========================================================================
  // HIGH: SMS & Phone
  // =========================================================================
  {
    rule: 'Twilio API Key',
    title: 'Twilio API Key',
    regex: /SK[a-f0-9]{32}/g,
    severity: 'high',
    description: 'Twilio keys can send SMS/calls and access account data.'
  },
  {
    rule: 'Twilio Account SID',
    title: 'Twilio Account SID',
    regex: /AC[a-f0-9]{32}/g,
    severity: 'medium',
    description: 'Twilio Account SIDs identify your account. Usually paired with auth token.'
  },

  // =========================================================================
  // HIGH: Databases & Backend Services
  // =========================================================================
  {
    rule: 'Firebase/Google Service Account',
    title: 'Firebase/Google Service Account',
    regex: /"type":\s*"service_account"/g,
    severity: 'high',
    description: 'Service account JSON files grant broad GCP/Firebase access.'
  },
  {
    rule: 'Supabase Service Role Key',
    title: 'Supabase Service Role Key',
    regex: /eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9\.[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+/g,
    severity: 'high',
    description: 'Supabase service role keys bypass Row Level Security. Keep server-side only.'
  },
  {
    rule: 'Upstash Redis REST Token',
    title: 'Upstash Redis REST Token',
    regex: /AX[a-zA-Z0-9]{34,}/g,
    severity: 'high',
    description: 'Upstash Redis tokens grant access to your serverless Redis database.'
  },
  {
    rule: 'Upstash QStash Token',
    title: 'Upstash QStash Token',
    regex: /qstash_[a-zA-Z0-9]{32,}/g,
    severity: 'high',
    description: 'Upstash QStash tokens can schedule and manage message queues.'
  },
  {
    rule: 'Turso Database URL',
    title: 'Turso Database URL',
    regex: /libsql:\/\/[^.]+\.turso\.io/g,
    severity: 'high',
    description: 'Turso database URLs. Check for embedded auth tokens in full connection string.'
  },
  {
    rule: 'Convex Deployment URL',
    title: 'Convex Deployment URL',
    regex: /https:\/\/[a-z]+-[a-z]+-[0-9]+\.convex\.cloud/g,
    severity: 'medium',
    description: 'Convex deployment URLs identify your backend. Check for paired secrets.'
  },

  // =========================================================================
  // HIGH: Hosting & Deployment
  // =========================================================================
  {
    rule: 'Vercel Token',
    title: 'Vercel Token',
    regex: /vercel_[a-zA-Z0-9]{24}/gi,
    severity: 'high',
    description: 'Vercel tokens can deploy and manage your projects.'
  },
  {
    rule: 'NPM Token',
    title: 'NPM Token',
    regex: /npm_[a-zA-Z0-9]{36}/g,
    severity: 'high',
    description: 'NPM tokens can publish packages under your account.'
  },
  {
    rule: 'Heroku API Key',
    title: 'Heroku API Key',
    regex: /[hH]eroku.*[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}/g,
    severity: 'high',
    description: 'Heroku API keys can manage apps and dynos.'
  },
  {
    rule: 'DigitalOcean Token',
    title: 'DigitalOcean Token',
    regex: /dop_v1_[a-f0-9]{64}/g,
    severity: 'high',
    description: 'DigitalOcean tokens can manage droplets and resources.'
  },
  {
    rule: 'Render API Key',
    title: 'Render API Key',
    regex: /rnd_[a-zA-Z0-9]{32,}/g,
    severity: 'high',
    description: 'Render API keys can manage your services and deployments.'
  },
  {
    rule: 'Fly.io Token',
    title: 'Fly.io Token',
    regex: /FlyV1\s+[a-zA-Z0-9_-]{43}/g,
    severity: 'high',
    description: 'Fly.io tokens can deploy and manage your applications.'
  },
  {
    rule: 'Railway Token',
    title: 'Railway Token',
    regex: /(?:railway|RAILWAY)[_-]?token["']?\s*[:=]\s*["']?([a-f0-9-]{36})["']?/gi,
    severity: 'high',
    description: 'Railway API tokens can manage your services.'
  },
  {
    rule: 'Netlify Personal Access Token',
    title: 'Netlify Personal Access Token',
    regex: /nfp_[a-zA-Z0-9]{40}/g,
    severity: 'high',
    description: 'Netlify PATs can manage sites and deploys.'
  },
  {
    rule: 'Cloudflare API Token',
    title: 'Cloudflare API Token',
    regex: /(?:cloudflare|CF)[_-]?(?:api[_-]?)?token["']?\s*[:=]\s*["']?([a-zA-Z0-9_-]{40})["']?/gi,
    severity: 'high',
    description: 'Cloudflare API tokens can manage DNS, workers, and other services.'
  },

  // =========================================================================
  // HIGH: Auth Providers
  // =========================================================================
  {
    rule: 'Clerk Publishable Key (Live)',
    title: 'Clerk Publishable Key (Live)',
    regex: /pk_live_[a-zA-Z0-9]{27,}/g,
    severity: 'medium',
    description: 'Clerk publishable keys are meant for frontend but verify it\'s intentional.'
  },
  {
    rule: 'Clerk Test Secret Key',
    title: 'Clerk Test Secret Key',
    regex: /sk_test_[a-zA-Z0-9]{27,}/g,
    severity: 'medium',
    description: 'Clerk test keys are lower risk but should still be in environment variables.'
  },
  {
    rule: 'Auth0 Domain with Credentials',
    title: 'Auth0 Domain with Credentials',
    regex: /https:\/\/[^.]+\.auth0\.com.*client_secret/gi,
    severity: 'critical',
    description: 'Auth0 URLs with embedded client secrets should never be in code.'
  },
  {
    rule: 'Supabase Anon Key in Code',
    title: 'Supabase Anon Key in Code',
    regex: /(?:supabase|SUPABASE)[_-]?(?:anon[_-]?)?key["']?\s*[:=]\s*["']?(eyJ[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+)["']?/gi,
    severity: 'medium',
    description: 'Supabase anon keys. Safe for frontend but verify RLS is enabled.'
  },
  {
    rule: 'Stytch Secret Key',
    title: 'Stytch Secret Key',
    regex: /secret-(?:live|test)-[a-zA-Z0-9]{30,}/g,
    severity: 'critical',
    description: 'Stytch secret keys grant full access to your authentication system.'
  },
  {
    rule: 'Okta API Token',
    title: 'Okta API Token',
    regex: /(?:okta|OKTA)[_-]?(?:api[_-]?)?token["']?\s*[:=]\s*["']?(00[a-zA-Z0-9_-]{38})["']?/gi,
    severity: 'high',
    description: 'Okta API tokens can manage your identity provider and user directory.'
  },

  // =========================================================================
  // CRITICAL: Additional Cloud/Infra
  // =========================================================================
  {
    rule: 'Azure Storage Connection String',
    title: 'Azure Storage Connection String',
    regex: /DefaultEndpointsProtocol=https;AccountName=[^;]{1,50};AccountKey=[a-zA-Z0-9+/=]{44,}/g,
    severity: 'critical',
    description: 'Azure Storage connection strings contain account keys with full storage access.'
  },
  {
    rule: 'AWS Session Token',
    title: 'AWS Session Token',
    regex: /(?:aws_session_token|aws_security_token)[\s]*[=:][\s]*["']?([A-Za-z0-9/+=]{100,})["']?/gi,
    severity: 'critical',
    description: 'AWS session tokens are temporary credentials that still grant account access.'
  },
  {
    rule: 'PlanetScale Service Token',
    title: 'PlanetScale Service Token',
    regex: /pscale_tkn_[a-zA-Z0-9_-]{32,}/g,
    severity: 'critical',
    description: 'PlanetScale service tokens grant programmatic database branch access.'
  },
  {
    rule: 'Shopify Admin API Access Token',
    title: 'Shopify Admin API Access Token',
    regex: /shpat_[a-fA-F0-9]{32}/g,
    severity: 'critical',
    description: 'Shopify admin tokens grant full store management access including orders and customers.'
  },
  {
    rule: 'Shopify Custom App Access Token',
    title: 'Shopify Custom App Access Token',
    regex: /shpca_[a-fA-F0-9]{32}/g,
    severity: 'critical',
    description: 'Shopify custom app tokens provide scoped store admin access.'
  },

  // =========================================================================
  // HIGH: Productivity & SaaS
  // =========================================================================
  {
    rule: 'Linear API Key',
    title: 'Linear API Key',
    regex: /lin_api_[a-zA-Z0-9]{40}/g,
    severity: 'high',
    description: 'Linear API keys can access your project management data.'
  },
  {
    rule: 'Notion API Key',
    title: 'Notion API Key',
    regex: /secret_[a-zA-Z0-9]{43}/g,
    severity: 'high',
    description: 'Notion API keys can access and modify your workspace content.'
  },
  {
    rule: 'Airtable API Key',
    title: 'Airtable API Key',
    regex: /pat[a-zA-Z0-9]{14}\.[a-f0-9]{64}/g,
    severity: 'high',
    description: 'Airtable personal access tokens grant access to your bases.'
  },
  {
    rule: 'Figma Personal Access Token',
    title: 'Figma Personal Access Token',
    regex: /figd_[a-zA-Z0-9_-]{40,}/g,
    severity: 'high',
    description: 'Figma PATs can access your design files and projects.'
  },

  // =========================================================================
  // HIGH: AI/ML Providers (2025-2026 additions)
  // =========================================================================
  {
    rule: 'xAI (Grok) API Key',
    title: 'xAI (Grok) API Key',
    regex: /xai-[A-Za-z0-9]{52,}/g,
    severity: 'high',
    description: 'xAI API keys grant access to Grok models and incur usage charges on your account.'
  },
  {
    rule: 'Tavily API Key',
    title: 'Tavily API Key',
    regex: /tvly-[a-zA-Z0-9]{32,}/g,
    severity: 'high',
    description: 'Tavily API keys grant access to their AI-powered search service.'
  },
  {
    rule: 'Cerebras API Key',
    title: 'Cerebras API Key',
    regex: /csk-[a-zA-Z0-9]{48,}/g,
    severity: 'high',
    description: 'Cerebras API keys provide access to fast AI inference.'
  },
  {
    rule: 'Pinecone API Key',
    title: 'Pinecone API Key',
    regex: /pcsk_[a-zA-Z0-9]{47}_[a-zA-Z0-9]{47}/g,
    severity: 'high',
    description: 'Pinecone API keys grant access to your vector database indexes.'
  },
  {
    rule: 'ElevenLabs API Key',
    title: 'ElevenLabs API Key',
    regex: /(?:elevenlabs|ELEVENLABS)[_-]?(?:api[_-]?)?key["']?\s*[:=]\s*["']?([a-fA-F0-9]{32})["']?/gi,
    severity: 'high',
    description: 'ElevenLabs API keys grant access to their voice AI cloning and synthesis service.'
  },
  {
    rule: 'DeepSeek API Key',
    title: 'DeepSeek API Key',
    regex: /(?:deepseek|DEEPSEEK)[_-]?(?:api[_-]?)?key["']?\s*[:=]\s*["']?(sk-[a-zA-Z0-9]{32,})["']?/gi,
    severity: 'high',
    description: 'DeepSeek API keys grant access to their language models.'
  },
  {
    rule: 'Voyage AI API Key',
    title: 'Voyage AI API Key',
    regex: /(?:voyage|VOYAGE)[_-]?(?:ai[_-]?)?(?:api[_-]?)?key["']?\s*[:=]\s*["']?([a-zA-Z0-9]{32,})["']?/gi,
    severity: 'high',
    requiresEntropyCheck: true,
    description: 'Voyage AI API keys provide access to their embedding and reranking models.'
  },
  {
    rule: 'Fireworks AI API Key',
    title: 'Fireworks AI API Key',
    regex: /(?:fireworks|FIREWORKS)[_-]?(?:api[_-]?)?key["']?\s*[:=]\s*["']?([a-zA-Z0-9]{32,})["']?/gi,
    severity: 'high',
    requiresEntropyCheck: true,
    description: 'Fireworks AI API keys grant access to fast open-source model inference.'
  },
  {
    rule: 'Anyscale API Key',
    title: 'Anyscale API Key',
    regex: /esecret_[a-zA-Z0-9]{32,}/g,
    severity: 'high',
    description: 'Anyscale API keys grant access to their managed Ray and LLM endpoints.'
  },

  // =========================================================================
  // HIGH: Payments (Additional)
  // =========================================================================
  {
    rule: 'Stripe Test Secret Key',
    title: 'Stripe Test Secret Key',
    regex: /sk_test_[a-zA-Z0-9]{24,}/g,
    severity: 'medium',
    description: 'Stripe test keys are lower risk but should still be in environment variables.'
  },
  {
    rule: 'Stripe Live Publishable Key',
    title: 'Stripe Live Publishable Key',
    regex: /pk_live_[a-zA-Z0-9]{24,}/g,
    severity: 'medium',
    description: 'Stripe publishable keys are meant for frontend but verify it\'s intentional.'
  },
  {
    rule: 'Stripe Webhook Secret',
    title: 'Stripe Webhook Secret',
    regex: /whsec_[a-zA-Z0-9]{32,}/g,
    severity: 'high',
    description: 'Stripe webhook secrets validate incoming webhooks. Keep server-side only.'
  },
  {
    rule: 'Lemon Squeezy API Key',
    title: 'Lemon Squeezy API Key',
    regex: /(?:lemon|LEMON)[_-]?(?:squeezy|SQUEEZY)?[_-]?(?:api[_-]?)?key["']?\s*[:=]\s*["']?([a-f0-9-]{36})["']?/gi,
    severity: 'high',
    description: 'Lemon Squeezy API keys can manage your store and orders.'
  },
  {
    rule: 'Paddle API Key',
    title: 'Paddle API Key',
    regex: /(?:paddle|PADDLE)[_-]?(?:api[_-]?)?key["']?\s*[:=]\s*["']?([a-f0-9]{64})["']?/gi,
    severity: 'high',
    description: 'Paddle API keys can manage your subscriptions and payments.'
  },
  {
    rule: 'Stripe Restricted Key',
    title: 'Stripe Restricted Key',
    regex: /rk_(?:live|test)_[a-zA-Z0-9]{24,}/g,
    severity: 'high',
    description: 'Stripe restricted keys have scoped permissions but still grant API access.'
  },
  {
    rule: 'Square Access Token',
    title: 'Square Access Token',
    regex: /EAAAl[0-9a-zA-Z_-]{50,}/g,
    severity: 'high',
    description: 'Square access tokens can process payments and manage store data.'
  },
  {
    rule: 'Square OAuth Token',
    title: 'Square OAuth Token',
    regex: /sq0[a-z]tp-[a-zA-Z0-9_-]{22}/g,
    severity: 'high',
    description: 'Square OAuth tokens authorize Square API access for a merchant account.'
  },
  {
    rule: 'Shopify Shared Secret',
    title: 'Shopify Shared Secret',
    regex: /shpss_[a-fA-F0-9]{32}/g,
    severity: 'high',
    description: 'Shopify shared secrets validate webhook payload signatures.'
  },
  {
    rule: 'Braintree Access Token',
    title: 'Braintree Access Token',
    regex: /access_token\$(?:production|sandbox)\$[a-z0-9]{16}\$[a-f0-9]{32}/g,
    severity: 'critical',
    description: 'Braintree access tokens grant full payment processing access.'
  },

  // =========================================================================
  // HIGH: Realtime & Messaging
  // =========================================================================
  {
    rule: 'Pusher App Secret',
    title: 'Pusher App Secret',
    regex: /(?:pusher|PUSHER)[_-]?(?:app[_-]?)?secret["']?\s*[:=]\s*["']?([a-f0-9]{32})["']?/gi,
    severity: 'high',
    description: 'Pusher app secrets authenticate private and presence channel subscriptions.'
  },
  {
    rule: 'Ably API Key',
    title: 'Ably API Key',
    regex: /(?:ably|ABLY)[_-]?(?:api[_-]?)?key["']?\s*[:=]\s*["']?([a-zA-Z0-9_-]{8}\.[a-zA-Z0-9_-]{6}:[a-zA-Z0-9+/=_-]{43,})["']?/gi,
    severity: 'high',
    description: 'Ably API keys grant full publish and subscribe access to your realtime channels.'
  },
  {
    rule: 'Mapbox Access Token',
    title: 'Mapbox Access Token',
    regex: /pk\.eyJ1[a-zA-Z0-9._-]{40,}/g,
    severity: 'medium',
    description: 'Mapbox tokens can incur charges if abused. Restrict token scope and allowed URLs.'
  },

  // =========================================================================
  // HIGH: DevOps & CI/CD
  // =========================================================================
  {
    rule: 'CircleCI Personal API Token',
    title: 'CircleCI Personal API Token',
    regex: /CCIPAT_[a-zA-Z0-9]{40,}/g,
    severity: 'high',
    description: 'CircleCI API tokens can trigger builds, read logs, and access pipeline data.'
  },
  {
    rule: 'Sentry Auth Token',
    title: 'Sentry Auth Token',
    regex: /sntrys_[a-zA-Z0-9_]{64,}/g,
    severity: 'high',
    description: 'Sentry auth tokens provide full API access to your error data and project settings.'
  },
  {
    rule: 'Terraform Cloud Token',
    title: 'Terraform Cloud Token',
    regex: /(?:terraform|TFC)[_-]?(?:api[_-]?)?token["']?\s*[:=]\s*["']?([a-zA-Z0-9]{14}\.atlasv1\.[a-zA-Z0-9_-]{67,})["']?/gi,
    severity: 'high',
    description: 'Terraform Cloud tokens can read and apply infrastructure state.'
  },
  {
    rule: 'Cloudinary API Secret',
    title: 'Cloudinary API Secret',
    regex: /(?:cloudinary|CLOUDINARY)[_-]?(?:api[_-]?)?secret["']?\s*[:=]\s*["']?([a-zA-Z0-9_-]{27,})["']?/gi,
    severity: 'high',
    requiresEntropyCheck: true,
    description: 'Cloudinary API secrets grant access to your media library and transformations.'
  },
  {
    rule: 'Algolia Admin API Key',
    title: 'Algolia Admin API Key',
    regex: /(?:algolia|ALGOLIA)[_-]?(?:admin[_-]?)?(?:api[_-]?)?key["']?\s*[:=]\s*["']?([a-f0-9]{32})["']?/gi,
    severity: 'high',
    description: 'Algolia admin keys can modify indices and change search configuration.'
  },
  {
    rule: 'LaunchDarkly SDK Key',
    title: 'LaunchDarkly SDK Key',
    regex: /sdk-[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}/g,
    severity: 'high',
    description: 'LaunchDarkly SDK keys can read all feature flags and user data.'
  },

  // =========================================================================
  // HIGH: Analytics & Monitoring
  // =========================================================================
  {
    rule: 'Sentry DSN',
    title: 'Sentry DSN',
    regex: /https:\/\/[a-f0-9]{32}@[a-z0-9]+\.ingest\.sentry\.io\/[0-9]+/g,
    severity: 'medium',
    description: 'Sentry DSNs are semi-public but contain project identifiers.'
  },
  {
    rule: 'PostHog API Key',
    title: 'PostHog API Key',
    regex: /phc_[a-zA-Z0-9]{32,}/g,
    severity: 'medium',
    description: 'PostHog project API keys. Usually safe in frontend but verify.'
  },
  {
    rule: 'New Relic API Key',
    title: 'New Relic API Key',
    regex: /NRAK-[A-Z0-9]{27}/g,
    severity: 'high',
    description: 'New Relic API keys can access your monitoring data and configurations.'
  },
  {
    rule: 'Datadog API Key',
    title: 'Datadog API Key',
    regex: /(?:datadog|DD)[_-]?(?:api[_-]?)?key["']?\s*[:=]\s*["']?([a-f0-9]{32})["']?/gi,
    severity: 'high',
    description: 'Datadog API keys can access and send monitoring data.'
  },

  // =========================================================================
  // MEDIUM: Generic patterns (entropy-checked to reduce false positives)
  // requiresEntropyCheck: true → value is scored before reporting
  // =========================================================================
  {
    rule: 'Generic API Key Assignment',
    title: 'Generic API Key Assignment',
    regex: /["']?(?:api[_-]?key|apikey)["']?\s*[:=]\s*["']([a-zA-Z0-9_-]{20,})["']/gi,
    severity: 'medium',
    requiresEntropyCheck: true,
    description: 'Hardcoded API keys should be moved to environment variables.'
  },
  {
    rule: 'Generic Secret Assignment',
    title: 'Generic Secret Assignment',
    regex: /["']?(?:secret|secret[_-]?key)["']?\s*[:=]\s*["']([a-zA-Z0-9_-]{20,})["']/gi,
    severity: 'medium',
    requiresEntropyCheck: true,
    description: 'Hardcoded secrets should be moved to environment variables.'
  },
  {
    rule: 'Password Assignment',
    title: 'Password Assignment',
    regex: /(?<![.\w-])["']?(?:password|passwd|db_password|admin_password|root_password)["']?\s*[:=]\s*["']([^"']{8,})["']/gi,
    severity: 'medium',
    requiresEntropyCheck: true,
    description: 'Hardcoded passwords are a critical vulnerability.'
  },
  {
    rule: 'Database URL with Credentials',
    title: 'Database URL with Credentials',
    regex: /(mongodb|postgres|postgresql|mysql|redis):\/\/[^:]+:[^@]+@[^\s"']+/gi,
    severity: 'medium',
    requiresEntropyCheck: true,
    description: 'Database URLs with embedded passwords expose your database.'
  },
  {
    rule: 'Bearer Token in Code',
    title: 'Bearer Token in Code',
    regex: /["']Bearer\s+[a-zA-Z0-9_.=-]{20,}["']/gi,
    severity: 'medium',
    requiresEntropyCheck: true,
    description: 'Hardcoded bearer tokens should not be in source code.'
  },
  {
    rule: 'Basic Auth Header',
    title: 'Basic Auth Header',
    regex: /["']Basic\s+[A-Za-z0-9+/=]{20,}["']/gi,
    severity: 'medium',
    requiresEntropyCheck: true,
    description: 'Basic auth headers contain base64-encoded credentials.'
  },
  {
    rule: 'Private Key in Environment Variable',
    title: 'Private Key in Environment Variable',
    regex: /PRIVATE[_-]?KEY["']?\s*[:=]\s*["']([^"']+)["']/gi,
    severity: 'high',
    requiresEntropyCheck: true,
    description: 'Private keys should be loaded from files, not hardcoded.'
  }
];

// =============================================================================
// FILES AND DIRECTORIES TO SKIP
// =============================================================================

export const SKIP_DIRS = new Set([
  'node_modules',
  '.git',
  'scan-results',
  'venv',
  'env',
  '.venv',
  '__pycache__',
  '.next',
  '.nuxt',
  'dist',
  'build',
  'out',
  '.output',
  'coverage',
  '.nyc_output',
  'vendor',
  '.bundle',
  '.cache',
  '.parcel-cache',
  '.turbo',
  'bower_components',
  'jspm_packages',
  '.vercel',
  '.netlify',
  '.serverless',
  // Additional build/tooling output
  '.yarn',
  'storybook-static',
  'playwright-report',
  '.playwright',
  '.gradle',
  'target',           // Maven/Gradle build output
  '.pytest_cache',
  '.mypy_cache',
  '.ruff_cache',
  '.tox',
  'site-packages',
  '.pnpm',
  'jspm_packages',
  '.expo',
  '.docusaurus',
  '.storybook',
  '.praxis',
  '.praxis-backup',
]);

export const SKIP_EXTENSIONS = new Set([
  // Images
  '.png', '.jpg', '.jpeg', '.gif', '.svg', '.ico', '.webp', '.bmp', '.tiff',
  // Fonts
  '.woff', '.woff2', '.ttf', '.eot', '.otf',
  // Media
  '.mp3', '.mp4', '.wav', '.avi', '.mov', '.webm', '.ogg',
  // Archives
  '.zip', '.tar', '.gz', '.rar', '.7z', '.bz2',
  // Documents
  '.pdf', '.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx',
  // Lock files (usually very large and auto-generated)
  '.lock',
  // Minified files
  '.min.js', '.min.css',
  // Binaries
  '.exe', '.dll', '.so', '.dylib', '.bin', '.o', '.a',
  // Maps
  '.map',
  // Scan report artifacts (machine-generated; re-scanning re-flags old findings)
  '.sarif'
]);

// Auto-generated lockfiles — large, no real secrets, cause false positives
export const SKIP_FILENAMES = new Set([
  'package-lock.json',
  'pnpm-lock.yaml',
  'composer.lock',
  'Gemfile.lock',
  'Pipfile.lock',
  'poetry.lock',
  'cargo.lock',
  'pubspec.lock',
  'go.sum',
  'flake.lock',
  // Skip praxis's own output files to avoid scanning the report
  'praxis-report.html',
  'praxis-report.pdf',
]);

// Maximum file size to scan (1MB)
export const MAX_FILE_SIZE = 1_000_000;

// Scanner hardening: cap files materialized per scan so a pathological
// repo (or a hostile one) can't exhaust memory. Generous by design —
// 200k files exceeds any realistic repo; hostile trees are truncated.
export const MAX_SCAN_FILES = 200_000;

// =============================================================================
// .GITIGNORE LOADING
// =============================================================================

// Gitignore patterns that should NEVER be skipped by a security scanner.
// These files are gitignored precisely because they contain secrets or
// sensitive config — which is exactly what we want to detect.
const SECURITY_SENSITIVE_PATTERNS = new Set([
  '.env',
  '.env.local',
  '.env.development',
  '.env.development.local',
  '.env.test',
  '.env.test.local',
  '.env.production',
  '.env.production.local',
  '.env.staging',
  '*.pem',
  '*.key',
  '*.p12',
  '*.pfx',
  '*.jks',
  '*.keystore',
  '*.crt',
  '*.cer',
  'credentials.json',
  'service-account.json',
  'serviceAccountKey.json',
  '*.secret',
  'htpasswd',
  '.htpasswd',
  'id_rsa',
  'id_ed25519',
  '*.sqlite',
  '*.db',
  '.projects',
]);

/**
 * Load patterns from .gitignore file in the project root.
 * Returns an array of glob-compatible ignore patterns.
 *
 * Smart filtering: skips gitignored build output, caches, and vendor dirs,
 * but ALWAYS scans security-sensitive files (.env, *.key, *.pem, etc.)
 * even if they appear in .gitignore.
 */
function parseGitignoreFile(filePath, relDir = '', ignoredDirBasenames = new Set(), ignoredDirPaths = new Set()) {
  const prefix = relDir ? `${relDir}/` : '';
  const content = fs.readFileSync(filePath, 'utf-8');
  return content
    .split(/\r?\n/)
    .map(l => l.trim())
    .filter(l => l && !l.startsWith('#') && !l.startsWith('!'))
    .filter(p => !isSecuritySensitive(p))
    .flatMap(p => {
      if (p.startsWith('/')) {
        const clean = p.slice(1).replace(/\/$/, '');
        if (clean && !clean.includes('*')) {
          ignoredDirPaths.add(prefix ? `${prefix}${clean}` : clean);
        }
        return prefix + p.slice(1) + (p.endsWith('/') ? '**' : '');
      }
      if (p.endsWith('/')) {
        const clean = p.slice(0, -1);
        if (clean && !clean.includes('/') && !clean.includes('*')) {
          ignoredDirBasenames.add(clean);
        } else if (clean && !clean.includes('*')) {
          ignoredDirPaths.add(prefix ? `${prefix}${clean}` : clean);
        }
        return `${prefix}**/${p}**`;
      }
      if (!p.includes('/') && !p.includes('*')) {
        ignoredDirBasenames.add(p);
        return [`${prefix}**/${p}`, `${prefix}**/${p}/**`];
      }
      return `${prefix}**/${p}`;
    });
}

export function loadGitignorePatterns(rootPath) {
  const patterns = [];
  const ignoredDirBasenames = new Set();
  const ignoredDirPaths = new Set();
  const collect = (dir, relDir, depth) => {
    if (depth > 8) return;
    const gi = path.join(dir, '.gitignore');
    if (fs.existsSync(gi)) {
      try {
        patterns.push(...parseGitignoreFile(gi, relDir, ignoredDirBasenames, ignoredDirPaths));
      } catch { /* ignore unreadable .gitignore */ }
    }
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      if (!entry.isDirectory() || entry.isSymbolicLink()) continue;
      if (SKIP_DIRS.has(entry.name)) continue;
      const nextRel = relDir ? `${relDir}/${entry.name}` : entry.name;
      if (ignoredDirBasenames.has(entry.name) || ignoredDirPaths.has(nextRel)) continue;
      collect(path.join(dir, entry.name), nextRel, depth + 1);
    }
  };
  try {
    collect(rootPath, '', 0);
  } catch { /* fallback empty */ }
  return patterns;
}

/**
 * Parse .praxisignore (or walk upward? local root first) into fast-glob ignore globs.
 */
export function loadPraxisignorePatterns(rootPath) {
  const ignorePath = path.join(rootPath, '.praxisignore');
  try {
    if (!fs.existsSync(ignorePath)) return [];
    return fs.readFileSync(ignorePath, 'utf-8')
      .split('\n')
      .map(l => l.trim())
      .filter(l => l && !l.startsWith('#') && !l.startsWith('!'))
      .flatMap(p => {
        if (p.endsWith('/')) return [`**/${p}**`];
        if (p.startsWith('/')) return [p.slice(1)];
        return [`**/${p}`, p];
      });
  } catch {
    return [];
  }
}

/**
 * Check if a .gitignore pattern targets security-sensitive files.
 * These should always be scanned regardless of .gitignore.
 */
function isSecuritySensitive(pattern) {
  const cleaned = pattern.replace(/^\//, '').replace(/\/$/, '');
  if (SECURITY_SENSITIVE_PATTERNS.has(cleaned)) return true;
  // Check wildcard patterns like *.pem, *.key
  for (const sensitive of SECURITY_SENSITIVE_PATTERNS) {
    if (sensitive.startsWith('*') && cleaned.endsWith(sensitive.slice(1))) return true;
    if (cleaned === sensitive || cleaned.endsWith('/' + sensitive)) return true;
  }
  return false;
}

// =============================================================================
// SECURITY VULNERABILITY PATTERNS
// =============================================================================
//
// These patterns detect insecure code patterns (OWASP Top 10, misconfigs, etc.)
// They are distinct from SECRET_PATTERNS:
//   - Secrets    → move to env vars, rotate if exposed
//   - Vulns      → fix the code pattern, can't just rotate
//
// Each pattern includes category: 'vulnerability' to separate output sections.

// SECURITY_PATTERNS was removed in DES-06 (v1.4.0): every code-level check
// it carried (XSS, eval, SQLi, cmdi, pickle/yaml, TLS bypass, CORS, weak
// crypto, new Buffer) is owned by an agent rule table (InjectionTester,
// AuthBypassAgent, ConfigAuditor) with equal or better precision. Lightweight
// flows (score/watch/scan-secrets) compose those agent tables via
// cli/utils/lightweight-patterns.js instead of duplicating them here.
// patterns.js owns SECRET patterns only.

// =============================================================================
// TEST FILE PATTERNS (skipped by default, override with --include-tests)
// =============================================================================
// Test fixtures are the #1 source of false positives. They contain fake
// credentials, mock data, and example values that look like real secrets.

export const TEST_FILE_PATTERNS = [
  /\.test\.[jt]sx?$/,
  /\.spec\.[jt]sx?$/,
  /\.test\.py$/,
  /test_[^/]+\.py$/,
  /__tests__[/\\]/,
  /[/\\]tests?[/\\]/,
  /[/\\]test[/\\]/,
  /[/\\]fixtures?[/\\]/,
  /[/\\]mocks?[/\\]/,
  /[/\\]__mocks__[/\\]/,
  /[/\\]stubs?[/\\]/,
  /[/\\]fakes?[/\\]/,
  /\.stories\.[jt]sx?$/,   // Storybook story files
  /\.mock\.[jt]sx?$/,
];
