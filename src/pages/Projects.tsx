import { projects } from "../data/projects.ts";
import styles from "./Projects.module.css";

export default function Projects() {
  return (
    <section className={styles.projects}>
      <header className={styles.head}>
        <h1 className={styles.title}>projects</h1>
        <p className={styles.accent}>// things i have built</p>
      </header>
      <div className={styles.grid}>
        {projects.map((project) => (
          <article key={project.title} className={styles.card}>
            <h2 className={styles.cardTitle}>{project.title}</h2>
            <p className={styles.cardDesc}>{project.description}</p>
            <ul className={styles.tags}>
              {project.tags.map((tag) => (
                <li key={tag} className={styles.tag}>
                  {tag}
                </li>
              ))}
            </ul>
            {project.url && (
              <a
                className={styles.cardLink}
                href={project.url}
                target="_blank"
                rel="noreferrer"
              >
                view →
              </a>
            )}
          </article>
        ))}
      </div>
    </section>
  );
}
