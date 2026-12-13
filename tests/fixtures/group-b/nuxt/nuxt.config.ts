export default defineNuxtConfig({
  runtimeConfig: {
    stripeSecret: '',
    public: {
      apiBase: '/api',
      stripeSecretKey: '',
    },
  },
})
