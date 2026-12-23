// Arayuzun giris noktasi: React burada baslar ve App bilesenini index.html icindeki #root alanina cizer.
import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import App from './App.jsx'
import './styles.css'

// StrictMode gelistirme sirasinda olasi hatalari erken yakalamaya yardim eder.
createRoot(document.getElementById('root')).render(
  <StrictMode>
    <App />
  </StrictMode>,
)
