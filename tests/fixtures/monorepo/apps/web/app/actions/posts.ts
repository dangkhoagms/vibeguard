'use server'

import { db } from '@/lib/db'
import { auth } from '@/auth'

export async function deletePost(id: string) {
  await db.post.delete({ where: { id } })
}

export async function updatePost(id: string, title: string) {
  const session = await auth()
  if (!session) throw new Error('unauthorized')
  await db.post.update({ where: { id }, data: { title } })
}
