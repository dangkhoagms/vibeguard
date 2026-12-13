import { supabase } from '../supabase'

export default function Admin({ user }: { user: { role: string } }) {
  if (user.role !== 'admin') return null
  const ban = (id: string) => supabase.from('profiles').update({ banned: true }).eq('id', id)
  return <button onClick={() => ban('1')}>Ban</button>
}
