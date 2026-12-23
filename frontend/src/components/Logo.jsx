// Uygulama logosu (SVG): kalkan ve birbirine bagli uc nokta.
export default function Logo({ size = 36 }) {
  return (
    <svg width={size} height={size} viewBox="0 0 32 32" fill="none" aria-hidden="true" className="logo">
      <rect width="32" height="32" rx="11" fill="#3b6cff" />
      <path
        d="M16 6l8 3v6c0 5-3.5 8.5-8 10.5C11.5 23.5 8 20 8 15V9l8-3z"
        stroke="#f6efdd"
        strokeWidth="1.8"
        strokeLinejoin="round"
      />
      <path d="M16 13l-3.5 5h7L16 13z" stroke="#f6efdd" strokeWidth="1.3" strokeLinejoin="round" />
      <circle cx="16" cy="13" r="1.9" fill="#f6efdd" />
      <circle cx="12.5" cy="18" r="1.9" fill="#f6efdd" />
      <circle cx="19.5" cy="18" r="1.9" fill="#f6efdd" />
    </svg>
  )
}
