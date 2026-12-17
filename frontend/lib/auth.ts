// Access and refresh tokens live only in httpOnly cookies set by the API
// (proxied same-origin through the Next.js rewrite). Never store tokens in JS.
export const ACCESS_COOKIE_NAME = "access_token";
