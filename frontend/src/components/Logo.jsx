/** Brand mark (a hat on a violet tile) followed by the wordmark. */
export default function Logo() {
  return (
    <span className="logo">
      <span className="logo-mark" aria-hidden="true">
        <svg viewBox="0 0 32 32" width="30" height="30">
          <path d="M10.5 19.5v-7.3c0-1.7 1.2-3 2.9-3.1.9 0 1.7.6 2.6.6s1.7-.6 2.6-.6c1.7.1 2.9 1.4 2.9 3.1v7.3z" fill="#fff" />
          <path d="M10.5 15.6h11v2.5h-11z" fill="#5b21b6" />
          <rect x="6" y="19.5" width="20" height="3.2" rx="1.6" fill="#fff" />
        </svg>
      </span>
      <span className="logo-word glitch" data-text="PurpleHat">PurpleHat</span>
    </span>
  );
}
