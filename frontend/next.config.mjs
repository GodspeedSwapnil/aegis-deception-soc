/** @type {import('next').NextConfig} */
const nextConfig = {
  // shared/schemas has its own lockfile; stop Next guessing the workspace root.
  turbopack: { root: process.cwd() },
};

export default nextConfig;
