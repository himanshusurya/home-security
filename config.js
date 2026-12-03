// Server settings. The anon key is public by design: data is protected by the owner sign-in plus row-level security
// (security accounts are separate from the Family Gym accounts in the same Supabase project).
window.HS_CONFIG = {
  supabaseUrl: 'https://aqbwadfwuggmipmdqpui.supabase.co',
  anonKey: 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6ImFxYndhZGZ3dWdnbWlwbWRxcHVpIiwicm9sZSI6ImFub24iLCJpYXQiOjE3OTUzMzIzMTEsImV4cCI6MjExMDkwODMxMX0.qKCT0pvxwJMKK1-chAo2bHVWi-7JZYzIiY_DYMB_qno',
  // Owner accounts are <name>@userDomain (.invalid can never be a real domain). Created by supabase/setup.mjs.
  userDomain: 'home-security.invalid',
  owners: ['himanshu', 'mummy', 'papa'],
  // Web Push public key (the private half lives only on SAE in C:\PersonWatch\cloud.json).
  vapidPublicKey: 'BLNIeBfxCWj120Fo8dhM5pW0GrAL_wfWRvy_7nF3o-bNwwb3OUXrUsmgW-w7HcGiScqQfbhIGZ87lXMKadn-chI',
};
