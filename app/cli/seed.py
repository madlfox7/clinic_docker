from db import seed_clinic, seed_demo_activity, seed_users, seed_work_schedule


seed_users()
# the catalog, its schedule and the demo bookings go in only when there are
# no doctors yet; slots are still topped up every time, as before
empty_catalog = seed_clinic()
seed_work_schedule(empty_catalog)
if empty_catalog:
    seed_demo_activity()
