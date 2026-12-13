import { PUBLIC_SUPABASE_URL, PUBLIC_SERVICE_ROLE_KEY } from '$env/static/public'

export async function POST({ request }) {
  const body = await request.json()
  return db.insert(posts).values(body)
}
