import { Link } from "react-router-dom";
import styles from "./NotFound.module.css";

export default function NotFound() {
  return (
    <section className={styles.notFound}>
      <h1 className={styles.title}>404</h1>
      <p className={styles.accent}>nothing here</p>
      <Link to="/" className={styles.back}>
        ← back home
      </Link>
    </section>
  );
}
