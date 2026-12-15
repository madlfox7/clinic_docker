from db import seed_clinic, seed_demo_activity, seed_users, seed_work_schedule


seed_users()
empty_catalog = seed_clinic()
seed_work_schedule(empty_catalog)
if empty_catalog:
    seed_demo_activity()
