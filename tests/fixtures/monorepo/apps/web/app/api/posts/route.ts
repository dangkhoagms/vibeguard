import { db } from '@/lib/db'

export async function GET() {
  return Response.json(await db.post.findMany())
}

export async function POST(request: Request) {
  const body = await request.json()
  return Response.json(await db.post.create({ data: body }))
}
