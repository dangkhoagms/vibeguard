import OpenAI from 'openai'
const openai = new OpenAI({ apiKey: "__FAKE_OPENAI__" })
export async function POST(req: Request) { return Response.json(await openai.models.list()) }
