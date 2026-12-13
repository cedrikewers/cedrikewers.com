import { refreshSession } from "./auth";

const API = "/fileshare/api";

export interface FileEntry {
  name: string;
  size: number;
  uploaded: string;
  uploader: string | null;
  mine: boolean;
}

export interface FileList {
  files: FileEntry[];
  usedBytes: number;
  capBytes: number;
}

async function errorFrom(res: Response): Promise<string> {
  try {
    const data = (await res.json()) as { error?: string };
    if (data.error) return data.error;
  } catch {
    // fall through
  }
  return `request failed (${res.status})`;
}

/** Same-origin fetch: the cew_token cookie flows automatically; renew once on 401. */
async function apiFetch(path: string, init?: RequestInit): Promise<Response> {
  let res = await fetch(`${API}${path}`, init);
  if (res.status === 401) {
    const user = await refreshSession();
    if (user) res = await fetch(`${API}${path}`, init);
  }
  return res;
}

export async function listFiles(): Promise<FileList> {
  const res = await apiFetch("/files");
  if (!res.ok) throw new Error(await errorFrom(res));
  return (await res.json()) as FileList;
}

export async function deleteFile(name: string): Promise<void> {
  const res = await apiFetch(`/files/${encodeURIComponent(name)}`, { method: "DELETE" });
  if (!res.ok) throw new Error(await errorFrom(res));
}

/** Upload via XHR for progress events; renews the session once on 401. */
export async function uploadFile(file: File, onProgress: (pct: number) => void): Promise<string> {
  const send = () =>
    new Promise<string>((resolve, reject) => {
      const xhr = new XMLHttpRequest();
      xhr.open("POST", `${API}/files?name=${encodeURIComponent(file.name)}`);
      xhr.upload.onprogress = (e) => {
        if (e.lengthComputable) onProgress(Math.round((e.loaded / e.total) * 100));
      };
      xhr.onload = () => {
        if (xhr.status >= 200 && xhr.status < 300) {
          try {
            resolve((JSON.parse(xhr.responseText) as { name: string }).name);
          } catch {
            resolve(file.name);
          }
        } else if (xhr.status === 401) {
          reject(new Error("unauthorized"));
        } else {
          let msg = `upload failed (${xhr.status})`;
          try {
            msg = (JSON.parse(xhr.responseText) as { error?: string }).error ?? msg;
          } catch {
            // keep default
          }
          reject(new Error(msg));
        }
      };
      xhr.onerror = () => reject(new Error("network error"));
      xhr.send(file);
    });
  try {
    return await send();
  } catch (e) {
    if (e instanceof Error && e.message === "unauthorized") {
      const user = await refreshSession();
      if (user) return send();
    }
    throw e;
  }
}

export function fileUrl(name: string, inline: boolean): string {
  return `${API}/files/${encodeURIComponent(name)}${inline ? "?inline=1" : ""}`;
}

export function isInlineSafe(name: string): boolean {
  return /\.(png|jpe?g|gif|webp|avif|pdf)$/i.test(name);
}

export function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 ** 2) return `${(n / 1024).toFixed(1)} KB`;
  if (n < 1024 ** 3) return `${(n / 1024 ** 2).toFixed(1)} MB`;
  return `${(n / 1024 ** 3).toFixed(2)} GB`;
}
