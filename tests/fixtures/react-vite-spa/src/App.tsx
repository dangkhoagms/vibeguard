import { Route, Routes } from 'react-router-dom'
import Admin from './pages/Admin'

export default function App() {
  return (
    <Routes>
      <Route path="/admin" element={<Admin />} />
    </Routes>
  )
}
