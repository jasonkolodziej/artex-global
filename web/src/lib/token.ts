function decodeBase64Url(segment: string): string {
  const b64 = segment.replace(/-/g, "+").replace(/_/g, "/");
  return atob(b64 + "=".repeat((4 - (b64.length % 4)) % 4));
}

/**
 * 쿠키 토큰이 형식상 유효하고 만료되지 않은 JWT 인지 확인한다.
 *
 * 서명 검증은 하지 않는다(서명 키는 Go 백엔드의 data/jwt.key 에만 있다). 모든 /api 요청은
 * 백엔드가 HS256 서명과 만료를 검증하므로 그것이 실제 인증 경계이고, 여기서는 아무 값이나 넣은
 * 쿠키(예: artex_token=x)나 만료된 토큰으로 로그인 후 화면이 열리는 것을 막는다.
 */
export function isUsableToken(token: string | undefined, nowSec = Math.floor(Date.now() / 1000)): boolean {
  if (!token || token.length > 4096) return false;
  const parts = token.split(".");
  if (parts.length !== 3 || parts.some((p) => !/^[A-Za-z0-9_-]+$/.test(p))) return false;
  try {
    const header = JSON.parse(decodeBase64Url(parts[0]));
    if (!header || typeof header !== "object" || header.alg !== "HS256") return false;
    const payload = JSON.parse(decodeBase64Url(parts[1]));
    if (!payload || typeof payload !== "object") return false;
    if (typeof payload.exp !== "number" || payload.exp <= nowSec) return false;
    if (typeof payload.nbf === "number" && payload.nbf > nowSec) return false;
    return true;
  } catch {
    return false;
  }
}
