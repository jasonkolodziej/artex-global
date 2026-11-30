import type { NextRequest } from "next/server";
import { NextResponse } from "next/server";

const AUTH_PAGES = ["/login", "/setup"];
const TOKEN_COOKIE = "artex_token";

// Mock demo 빌드 여부. NEXT_PUBLIC_* 는 빌드 시점에 번들로 인라인되므로 요청으로 바꿀 수 없다.
// mock 빌드는 next.config.mjs 에서 /api 리버스 프록시 자체를 만들지 않으므로(백엔드 없음),
// 페이지 가드를 건너뛰어도 보호할 데이터가 없다. 그 밖의 빌드에서는 절대 우회하지 않는다.
const IS_MOCK_BUILD = process.env.NEXT_PUBLIC_MOCK === "1";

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

export function proxy(request: NextRequest) {
  // Mock demo：백엔드가 없는 데모 빌드에서만 가드를 건너뛴다(위 IS_MOCK_BUILD 설명 참조).
  if (IS_MOCK_BUILD) return NextResponse.next();

  const { pathname } = request.nextUrl;
  const rawToken = request.cookies.get(TOKEN_COOKIE)?.value;
  const hasToken = isUsableToken(rawToken);
  const isAuthPage = AUTH_PAGES.some((p) => pathname === p || pathname.startsWith(`${p}/`));

  // 미로그인(또는 위조·만료 토큰) → 로그인 페이지로. 쓸 수 없는 쿠키는 함께 지운다.
  if (!hasToken && !isAuthPage) {
    const res = NextResponse.redirect(new URL("/login", request.url));
    if (rawToken !== undefined) res.cookies.delete(TOKEN_COOKIE);
    return res;
  }

  // 로그인 상태에서 로그인/초기화 페이지 접근 → 메인 화면으로
  if (hasToken && isAuthPage) {
    return NextResponse.redirect(new URL("/function/tasks", request.url));
  }

  return NextResponse.next();
}

export const config = {
  // 跳过 Next.js 内部路由、API 路由、favicon 及 public/ 下的静态文件（含图片、字体等）
  matcher: [
    "/((?!_next/static|_next/image|favicon\\.ico|api/|.*\\.(?:png|jpg|jpeg|gif|webp|svg|ico|woff2?|ttf|otf)$).*)",
  ],
};
