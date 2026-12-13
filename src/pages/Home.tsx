import styles from "./Home.module.css";

// To show your profile picture: drop a file into /public (e.g. public/profile.jpg)
// and set PROFILE_PHOTO to its path, e.g. "/profile.jpg".
const PROFILE_PHOTO = "/public/me.jpg";

export default function Home() {
  return (
    <section className={styles.home}>
      <div className={styles.photo}>
        {PROFILE_PHOTO ? (
          <img className={styles.photoImg} src={PROFILE_PHOTO} alt="cedrik ewers" />
        ) : (
          <span className={styles.photoHint}>your photo here</span>
        )}
      </div>
    </section>
  );
}
