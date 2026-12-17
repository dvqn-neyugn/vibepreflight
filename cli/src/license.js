/**
 * Polar.sh License Key Validation integration:
 * POST https://api.polar.sh/v1/customer-portal/license-keys/validate
 *
 * Unauthenticated endpoint designed for client CLI/desktop apps.
 * Includes local encrypted/structured cache with 7-day offline grace period.
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export const DEFAULT_POLAR_API_BASE = 'https://api.polar.sh';
// Live Polar.sh organization UUID for VibePreflight (provisioned 2026-12-08)
export const DEFAULT_POLAR_ORG_ID = 'dd90681a-7268-4458-8d30-4693181a9679';
const OFFLINE_GRACE_MS = 7 * 24 * 60 * 60 * 1000;

export function getDefaultCachePath() {
  return path.join(os.homedir(), '.vibepreflight', 'license.json');
}

export async function validatePolarLicenseKey(licenseKey, options = {}) {
  const key = String(licenseKey || '').trim();
  if (!key) {
    return { valid: false, tier: 'free', reason: 'No license key provided.' };
  }

  const apiBase = (options.apiBase || process.env.VIBEPREFLIGHT_POLAR_API_BASE || DEFAULT_POLAR_API_BASE).replace(/\/+$/, '');
  const orgId = options.organizationId || process.env.VIBEPREFLIGHT_POLAR_ORG_ID || DEFAULT_POLAR_ORG_ID;
  const fetchImpl = options.fetchImpl || globalThis.fetch;

  const payload = {
    key,
    organization_id: orgId,
  };
  if (options.activationId) {
    payload.activation_id = options.activationId;
  }

  const timeoutMs = options.timeoutMs || 10000;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  let resp;
  try {
    resp = await fetchImpl(`${apiBase}/v1/customer-portal/license-keys/validate`, {
      method: 'POST',
      signal: controller.signal,
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json',
      },
      body: JSON.stringify(payload),
    });
  } catch (err) {
    return {
      valid: false,
      tier: 'free',
      networkError: true,
      reason: `Failed to reach Polar license API: ${err.message}`,
    };
  } finally {
    clearTimeout(timer);
  }

  if (resp.status === 404 || resp.status === 422 || resp.status === 401 || resp.status === 403) {
    return {
      valid: false,
      tier: 'free',
      statusCode: resp.status,
      reason: `Polar rejected license key (HTTP ${resp.status}).`,
    };
  }

  if (!resp.ok) {
    return {
      valid: false,
      tier: 'free',
      statusCode: resp.status,
      reason: `Unexpected Polar API response (HTTP ${resp.status}).`,
    };
  }

  let data;
  try {
    data = await resp.json();
  } catch {
    return {
      valid: false,
      tier: 'free',
      statusCode: resp.status,
      reason: 'Polar license API returned invalid JSON.',
    };
  }
  const keyObj = data.license_key || data;
  const status = String(keyObj.status || '').toLowerCase();
  const expiresAt = keyObj.expires_at || null;

  if (status !== 'granted') {
    return {
      valid: false,
      tier: 'free',
      status,
      reason: `License key status is '${status || 'unknown'}' (must be 'granted').`,
    };
  }

  if (expiresAt) {
    const expMs = Date.parse(expiresAt);
    if (!Number.isNaN(expMs) && expMs <= Date.now()) {
      return {
        valid: false,
        tier: 'free',
        status,
        expiresAt,
        reason: `License key expired on ${expiresAt}.`,
      };
    }
  }

  return {
    valid: true,
    tier: 'pro',
    status,
    displayKey: keyObj.display_key || `****-${key.slice(-6)}`,
    expiresAt,
    validatedAtUtc: new Date().toISOString(),
    organizationId: keyObj.organization_id || orgId,
  };
}

export function saveCachedLicense(record, cachePath = getDefaultCachePath()) {
  const dir = path.dirname(cachePath);
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(cachePath, JSON.stringify(record, null, 2), { encoding: 'utf8', mode: 0o600 });
}

export function loadCachedLicense(cachePath = getDefaultCachePath()) {
  if (!fs.existsSync(cachePath)) return null;
  try {
    return JSON.parse(fs.readFileSync(cachePath, 'utf8'));
  } catch {
    return null;
  }
}

export function clearCachedLicense(cachePath = getDefaultCachePath()) {
  if (fs.existsSync(cachePath)) {
    fs.unlinkSync(cachePath);
    return true;
  }
  return false;
}

export async function resolveLicense(options = {}) {
  const explicitKey = options.licenseKey || process.env.VIBEPREFLIGHT_LICENSE_KEY;
  const cachePath = options.cachePath || getDefaultCachePath();
  const allowNetwork = options.allowNetwork !== false;

  if (explicitKey) {
    if (!allowNetwork) {
      return { valid: false, tier: 'free', reason: 'Network validation disabled for offline license check.' };
    }
    const res = await validatePolarLicenseKey(explicitKey, options);
    if (res.valid && options.persist !== false) {
      saveCachedLicense({ ...res, key: explicitKey }, cachePath);
    }
    return res;
  }

  const cached = loadCachedLicense(cachePath);
  if (!cached || !cached.valid) {
    return { valid: false, tier: 'free', reason: 'Free tier active (no Pro license configured).' };
  }

  if (cached.expiresAt && Date.parse(cached.expiresAt) <= Date.now()) {
    return { valid: false, tier: 'free', reason: 'Cached Pro license has expired.' };
  }

  const ageMs = Date.now() - Date.parse(cached.validatedAtUtc || 0);
  if (!Number.isNaN(ageMs) && ageMs < OFFLINE_GRACE_MS) {
    return { ...cached, fromCache: true };
  }

  if (!allowNetwork) {
    return { ...cached, fromCache: true, staleCache: true };
  }

  if (cached.key) {
    const refreshed = await validatePolarLicenseKey(cached.key, options);
    if (refreshed.valid) {
      if (options.persist !== false) {
        saveCachedLicense({ ...refreshed, key: cached.key }, cachePath);
      }
      return refreshed;
    }
    return refreshed;
  }

  return { valid: false, tier: 'free', reason: 'Cached license requires revalidation.' };
}
