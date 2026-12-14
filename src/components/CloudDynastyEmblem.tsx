import React from 'react';

interface CloudDynastyEmblemProps {
  className?: string;
}

export const CloudDynastyEmblem: React.FC<CloudDynastyEmblemProps> = ({
  className = 'w-6 h-6',
}) => (
  <svg
    viewBox="0 0 36 36"
    fill="none"
    xmlns="http://www.w3.org/2000/svg"
    className={className}
    aria-hidden="true"
  >
    {/* Sovereign celestial ring */}
    <circle
      cx="18"
      cy="18"
      r="15.25"
      stroke="#AAB7C8"
      strokeOpacity="0.45"
      strokeWidth="1.2"
    />
    {/* Horizon cloud-arch */}
    <path
      d="M7.5 21.5C9.2 15.6 13.1 12.2 18 12.2C22.9 12.2 26.8 15.6 28.5 21.5"
      stroke="#D9E0E8"
      strokeWidth="1.4"
      strokeLinecap="round"
    />
    {/* Imperial diamond axis */}
    <path
      d="M18 6.5L23.2 18L18 29.5L12.8 18L18 6.5Z"
      stroke="#C8A96B"
      strokeWidth="1.35"
      strokeLinejoin="round"
    />
    {/* Center star apex */}
    <circle cx="18" cy="18" r="2.1" fill="#C8A96B" />
  </svg>
);
