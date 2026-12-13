import { useCallback, useEffect, useRef, useState } from "react";
import { loginUrl, refreshSession, type AuthUser } from "../auth";
import {
  deleteFile,
  fileUrl,
  formatBytes,
  isInlineSafe,
  listFiles,
  uploadFile,
  type FileEntry,
} from "../fileshare";
import styles from "./Fileshare.module.css";

export default function Fileshare() {
  const [user, setUser] = useState<AuthUser | null>(null);
  const [files, setFiles] = useState<FileEntry[]>([]);
  const [used, setUsed] = useState(0);
  const [cap, setCap] = useState(2 * 1024 ** 3);
  const [busy, setBusy] = useState(false);
  const [progress, setProgress] = useState<{ name: string; pct: number } | null>(null);
  const [error, setError] = useState("");
  const [dragOver, setDragOver] = useState(false);
  const inputRef = useRef<HTMLInputElement>(null);

  const load = useCallback(async () => {
    try {
      const data = await listFiles();
      setFiles(data.files);
      setUsed(data.usedBytes);
      setCap(data.capBytes);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }, []);

  useEffect(() => {
    refreshSession().then(setUser);
    load();
  }, [load]);

  async function handleFiles(list: FileList | null) {
    if (!list || list.length === 0 || busy) return;
    setBusy(true);
    setError("");
    for (const file of Array.from(list)) {
      setProgress({ name: file.name, pct: 0 });
      try {
        await uploadFile(file, (pct) => setProgress({ name: file.name, pct }));
      } catch (e) {
        setError(`${file.name}: ${e instanceof Error ? e.message : String(e)}`);
      }
    }
    setProgress(null);
    setBusy(false);
    if (inputRef.current) inputRef.current.value = "";
    await load();
  }

  async function handleDelete(name: string) {
    if (!window.confirm(`Delete "${name}"?`)) return;
    try {
      await deleteFile(name);
      await load();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }

  const pct = cap > 0 ? Math.min(100, (used / cap) * 100) : 0;

  return (
    <section className={styles.fs}>
      <header className={styles.head}>
        <h1 className={styles.title}>fileshare</h1>
        <p className={styles.accent}>// free-for-all bucket · anyone can download</p>
      </header>

      <div className={styles.usage}>
        <div className={styles.usageTrack}>
          <div className={styles.usageFill} style={{ width: `${pct}%` }} />
        </div>
        <span className={styles.usageLabel}>
          {formatBytes(used)} / {formatBytes(cap)}
        </span>
      </div>

      {user ? (
        <div
          className={`${styles.drop} ${dragOver ? styles.dropOver : ""}`}
          onDragOver={(e) => {
            e.preventDefault();
            setDragOver(true);
          }}
          onDragLeave={() => setDragOver(false)}
          onDrop={(e) => {
            e.preventDefault();
            setDragOver(false);
            handleFiles(e.dataTransfer.files);
          }}
          onClick={() => !busy && inputRef.current?.click()}
          onKeyDown={(e) => {
            if ((e.key === "Enter" || e.key === " ") && !busy) inputRef.current?.click();
          }}
          role="button"
          tabIndex={0}
          aria-label="upload files"
        >
          <input
            ref={inputRef}
            type="file"
            multiple
            hidden
            onChange={(e) => handleFiles(e.target.files)}
          />
          {progress ? (
            <span className={styles.dropText}>
              uploading {progress.name}… {progress.pct}%
            </span>
          ) : (
            <span className={styles.dropText}>
              drop files here or click to browse · max 100 MB each
            </span>
          )}
        </div>
      ) : (
        <div className={styles.dropStatic}>
          <span className={styles.dropText}>
            anyone can download — <a href={loginUrl("/fileshare")}>log in</a> to upload
          </span>
        </div>
      )}

      {error && (
        <p className={styles.error} role="alert">
          {error}
        </p>
      )}

      <ul className={styles.files}>
        {files.length === 0 && <li className={styles.empty}>no files yet</li>}
        {files.map((f) => (
          <li key={f.name} className={styles.row}>
            <a
              className={styles.name}
              href={fileUrl(f.name, isInlineSafe(f.name))}
              target="_blank"
              rel="noreferrer"
              title={f.name}
            >
              {f.name}
            </a>
            <span className={styles.meta}>{formatBytes(f.size)}</span>
            <span className={styles.meta}>{f.uploaded.slice(0, 10)}</span>
            <span className={`${styles.meta} ${styles.by}`}>{f.uploader ?? "anonymous"}</span>
            <span className={styles.actions}>
              <a
                className={styles.action}
                href={fileUrl(f.name, false)}
                title="download"
                aria-label={`download ${f.name}`}
              >
                ↓
              </a>
              {f.mine && (
                <button
                  type="button"
                  className={styles.action}
                  title="delete"
                  aria-label={`delete ${f.name}`}
                  onClick={() => handleDelete(f.name)}
                >
                  ×
                </button>
              )}
            </span>
          </li>
        ))}
      </ul>
    </section>
  );
}
