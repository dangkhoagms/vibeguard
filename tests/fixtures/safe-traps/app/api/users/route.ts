import jwt from 'jsonwebtoken'
export async function GET(req: Request) {
  const token = req.headers.get('authorization') ?? ''
  const user = jwt.verify(token, process.env.JWT_SECRET!, { algorithms: ['HS256'] })
  return Response.json(user)
}
