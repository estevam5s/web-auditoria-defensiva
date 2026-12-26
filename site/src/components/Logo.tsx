export function Simbolo({ className, cor }: { className?: string; cor?: string }) {
  return (
    <svg viewBox="40 40 180 176" className={className} aria-hidden="true">
      <path d="M169.7 74.3 A76 76 0 1 0 192 128" fill="none" stroke={cor || "#FF4F64"} strokeWidth="40" />
      <rect x="116" y="108" width="100" height="40" fill={cor || "#C6F432"} />
    </svg>
  );
}
export function Logo() {
  return (<span className="logo"><Simbolo className="logo-s" /><span>Supabase Guard</span></span>);
}
