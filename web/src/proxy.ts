import type { NextRequest } from "next/server";
import { NextResponse } from "next/server";

import { isUsableToken } from "@/lib/token";

const AUTH_PAGES = ["/login", "/setup"];
const TOKEN_COOKIE = "artex_token";

// Mock demo 빌드 여부. NEXT_PUBLIC_* 는 빌드 시점에 번들로 인라인되므로 요청으로 바꿀 수 없다.
// mock 빌드는 next.config.mjs 에서 /api 리버스 프록시 자체를 만들지 않으므로(백엔드 없음),
// 페이지 가드를 건너뛰어도 보호할 데이터가 없다. 그 밖의 빌드에서는 절대 우회하지 않는다.
const IS_MOCK_BUILD = process.env.NEXT_PUBLIC_MOCK === "1";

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
