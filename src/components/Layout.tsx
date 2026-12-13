import { useEffect, useState } from "react";
import { Link, NavLink, Outlet, useLocation } from "react-router-dom";
import { accountUrl, loginUrl, logout, refreshSession, type AuthUser } from "../auth.ts";
import { useTheme } from "../theme.ts";
import styles from "./Layout.module.css";

type NavItem = { label: string; to?: string; href?: string };

const navItems: NavItem[] = [
  { href: "https://cedrikewers.com/tres", label: "tres" },
  { to: "/projects", label: "projects" },
  { to: "/fileshare", label: "fileshare" },
];

function UserChip({ user, className }: { user: AuthUser | null; className: string }) {
  const inner = (
    <>
      <span className={styles.userIcon} aria-hidden="true">
        ▣
      </span>
      <span className={styles.userName}>{user ? user.email : "guest"}</span>
    </>
  );
  return user ? (
    <a className={className} href={accountUrl()} title="manage account">
      {inner}
    </a>
  ) : (
    <div className={className} title="not signed in">
      {inner}
    </div>
  );
}

export default function Layout() {
  const [collapsed, setCollapsed] = useState(false);
  const [menuOpen, setMenuOpen] = useState(false);
  const [user, setUser] = useState<AuthUser | null>(null);
  const { theme, toggle } = useTheme();
  const location = useLocation();

  // Pick up the central auth session (shared .cedrikewers.com cookie).
  useEffect(() => {
    let alive = true;
    refreshSession().then((u) => {
      if (alive) setUser(u);
    });
    return () => {
      alive = false;
    };
  }, []);

  // Close the mobile menu on navigation.
  useEffect(() => {
    setMenuOpen(false);
  }, [location.pathname]);

  // Lock body scroll while the full-screen mobile menu is open.
  useEffect(() => {
    document.body.style.overflow = menuOpen ? "hidden" : "";
    return () => {
      document.body.style.overflow = "";
    };
  }, [menuOpen]);

  return (
    <div className={styles.shell}>
      <aside
        className={`${styles.sidebar} ${collapsed ? styles.collapsed : ""} ${
          menuOpen ? styles.open : ""
        }`}
      >
        <div className={styles.sidebarHead}>
          <Link to="/" className={styles.logo}>
            cedrikewers.com
          </Link>
          <button
            type="button"
            className={styles.collapseBtn}
            onClick={() => setCollapsed(true)}
            aria-label="collapse menu"
          >
            «
          </button>
          <button
            type="button"
            className={styles.closeBtn}
            onClick={() => setMenuOpen(false)}
            aria-label="close menu"
          >
            ×
          </button>
        </div>
        <nav className={styles.nav} aria-label="main">
          {navItems.map((item) =>
            item.href ? (
              <a key={item.label} href={item.href} className={styles.navLink}>
                {item.label}
              </a>
            ) : (
              <NavLink
                key={item.label}
                to={item.to ?? "/"}
                className={({ isActive }) =>
                  `${styles.navLink} ${isActive ? styles.active : ""}`
                }
              >
                {item.label}
              </NavLink>
            ),
          )}
        </nav>
        <div className={styles.sidebarFoot}>
          <UserChip user={user} className={styles.menuUser} />
          <button
            type="button"
            className={styles.loginBtn}
            onClick={() => {
              if (user) {
                logout().then(() => setUser(null));
              } else {
                window.location.href = loginUrl();
              }
            }}
          >
            {user ? "log out" : "log in"}
          </button>
        </div>
      </aside>
      <div className={styles.column}>
        <header className={styles.topbar}>
          <div className={styles.topbarLeft}>
            {collapsed && (
              <button
                type="button"
                className={styles.expandBtn}
                onClick={() => setCollapsed(false)}
                aria-label="expand menu"
              >
                »
              </button>
            )}
            <Link to="/" className={styles.mobileLogo}>
              cedrikewers.com
            </Link>
          </div>
          <div className={styles.topbarRight}>
            <button
              type="button"
              className={styles.themeBtn}
              onClick={toggle}
              aria-label={`switch to ${theme === "dark" ? "light" : "dark"} mode`}
            >
              {theme === "dark" ? "light" : "dark"}
            </button>
            <UserChip user={user} className={styles.userArea} />
            <button
              type="button"
              className={styles.menuBtn}
              onClick={() => setMenuOpen(true)}
              aria-label="open menu"
              aria-expanded={menuOpen}
            >
              ≡
            </button>
          </div>
        </header>
        <main className={styles.main}>
          <Outlet />
        </main>
      </div>
    </div>
  );
}
