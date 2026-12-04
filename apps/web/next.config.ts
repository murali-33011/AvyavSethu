import type { NextConfig } from 'next';
const api = process.env.API_INTERNAL_BASE ?? 'http://localhost:8080';
const nextConfig: NextConfig = { poweredByHeader: false, reactStrictMode: true, async rewrites(){ return [{source:'/api/:path*',destination:`${api}/api/:path*`}]; } };
export default nextConfig;
