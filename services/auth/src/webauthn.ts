import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
} from "@simplewebauthn/server";
import type {
  AuthenticationResponseJSON,
  AuthenticatorTransport,
  RegistrationResponseJSON,
} from "@simplewebauthn/server";
import { b64url, b64urlDecode } from "./util";

function origins(env: Env): string[] {
  return env.ALLOWED_ORIGINS.split(",").map((s) => s.trim());
}

export interface StoredCredential {
  id: string;
  transports?: string[];
}

export async function registrationOptions(
  env: Env,
  user: { id: string; email: string },
  existing: StoredCredential[],
) {
  return generateRegistrationOptions({
    rpName: env.RP_NAME,
    rpID: env.RP_ID,
    userID: new TextEncoder().encode(user.id),
    userName: user.email,
    attestationType: "none",
    excludeCredentials: existing.map((k) => ({
      id: k.id,
      transports: k.transports as AuthenticatorTransport[] | undefined,
    })),
    authenticatorSelection: { residentKey: "preferred", userVerification: "preferred" },
  });
}

export async function verifyRegistration(
  env: Env,
  response: RegistrationResponseJSON,
  expectedChallenge: string,
): Promise<{ id: string; publicKey: string; counter: number; transports: string[] }> {
  const result = await verifyRegistrationResponse({
    response,
    expectedChallenge,
    expectedOrigin: origins(env),
    expectedRPID: env.RP_ID,
    requireUserVerification: false,
  });
  if (!result.verified || !result.registrationInfo) throw new Error("passkey verification failed");
  const credential = result.registrationInfo.credential;
  return {
    id: credential.id,
    publicKey: b64url(credential.publicKey),
    counter: credential.counter,
    transports: credential.transports ?? [],
  };
}

export async function authenticationOptions(env: Env, allow: StoredCredential[]) {
  return generateAuthenticationOptions({
    rpID: env.RP_ID,
    userVerification: "preferred",
    allowCredentials: allow.map((k) => ({
      id: k.id,
      transports: k.transports as AuthenticatorTransport[] | undefined,
    })),
  });
}

export async function verifyAuthentication(
  env: Env,
  response: AuthenticationResponseJSON,
  expectedChallenge: string,
  stored: { id: string; public_key: string; counter: number; transports: string[] },
): Promise<{ newCounter: number }> {
  const result = await verifyAuthenticationResponse({
    response,
    expectedChallenge,
    expectedOrigin: origins(env),
    expectedRPID: env.RP_ID,
    credential: {
      id: stored.id,
      publicKey: b64urlDecode(stored.public_key),
      counter: stored.counter,
      transports: stored.transports as AuthenticatorTransport[],
    },
    requireUserVerification: false,
  });
  if (!result.verified) throw new Error("passkey verification failed");
  return { newCounter: result.authenticationInfo.newCounter };
}
