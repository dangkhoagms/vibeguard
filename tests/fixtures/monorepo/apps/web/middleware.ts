import { auth } from '@/auth'

export default auth((req) => {
  if (!req.auth && req.nextUrl.pathname.startsWith('/api')) {
    return Response.redirect(new URL('/login', req.url))
  }
})
