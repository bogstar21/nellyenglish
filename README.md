# Nelly's English: deploy on Railway
1. Put this folder in a GitHub repo.
2. Railway: New Project > Deploy from GitHub repo.
3. In the same project: New > Database > PostgreSQL.
4. In your app service > Variables, add:
   - DATABASE_URL = ${{Postgres.DATABASE_URL}}
   - JWT_SECRET   = a long random text (30+ characters)
   - INVITE_CODE  = a secret word (people need it to create an account; optional but recommended)
5. Settings > Networking > Generate Domain. Open the link on both PCs.
Progress syncs every 20 seconds and when you come back to the tab.
