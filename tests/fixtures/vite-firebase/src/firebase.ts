import { initializeApp } from 'firebase/app'
const firebaseConfig = {
  apiKey: "__FAKE_GOOGLE__",
  authDomain: "demo-app.firebaseapp.com",
  projectId: "demo-app",
}
export const app = initializeApp(firebaseConfig)
