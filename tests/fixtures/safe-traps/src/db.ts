import postgres from 'postgres'
import { PrismaClient } from '@prisma/client'
const sql = postgres(process.env.DATABASE_URL!)
const prisma = new PrismaClient()
export const byId = (id: string) => sql`SELECT * FROM users WHERE id = ${id}`
export const byEmail = (email: string) => prisma.$queryRaw`SELECT * FROM users WHERE email = ${email}`
export const conn = `postgres://admin:${process.env.DB_PASSWORD}@db/app`
