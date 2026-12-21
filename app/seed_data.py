"""Demo data for cli.seed. Plain tables; db.py inserts them row by row."""

from datetime import date

SEED_SERVICES = [
    ("Preventive check-up", 20, 0),
    ("Dental examination", 30, 0),
    ("Dental cleaning", 45, 15),
    ("Cardiology consultation", 30, 10),
    ("ECG", 20, 10),
    ("Pediatric consultation", 30, 0),
    ("Vaccination", 15, 5),
    ("Gynecology consultation", 30, 10),
    ("Neurology consultation", 40, 10),
    ("ENT consultation", 20, 5),
    ("Dermatology consultation", 20, 5),
]

SEED_DOCTORS = {
    "doc@clinic.local": ("Anna Ohanyan", "Therapist", 8),
    "doc2@clinic.local": ("Levon Petrosyan", "Dentist", 5),
    "doc3@clinic.local": ("Sona Grigoryan", "Cardiologist", 12),
    "doc4@clinic.local": ("Armen Hakobyan", "Pediatrician", 10),
    "doc5@clinic.local": ("Lilit Avetisyan", "Gynecologist", 9),
    "doc6@clinic.local": ("Davit Mkrtchyan", "Neurologist", 15),
    "doc7@clinic.local": ("Mariam Karapetyan", "ENT (Otolaryngologist)", 7),
    "doc8@clinic.local": ("Tigran Harutyunyan", "Dermatologist", 6),
}

SEED_DOCTOR_SERVICES = {
    "doc@clinic.local": ["General consultation", "Preventive check-up"],
    "doc2@clinic.local": [
        "General consultation", "Dental examination", "Dental cleaning",
    ],
    "doc3@clinic.local": ["Cardiology consultation", "ECG"],
    "doc4@clinic.local": ["Pediatric consultation", "Vaccination"],
    "doc5@clinic.local": ["Gynecology consultation"],
    "doc6@clinic.local": ["Neurology consultation"],
    "doc7@clinic.local": ["ENT consultation"],
    "doc8@clinic.local": ["Dermatology consultation"],
}

MON_FRI = range(5)

SEED_WORK_HOURS = {
    "doc@clinic.local": [(d, "09:00", "12:00", 30) for d in MON_FRI],
    "doc2@clinic.local": [(d, "09:00", "11:00", 30) for d in (0, 2, 4)],
    "doc3@clinic.local": [(d, "10:00", "14:00", 30) for d in range(4)],
    "doc4@clinic.local": [(d, "08:30", "12:30", 30) for d in MON_FRI],
    "doc5@clinic.local": [(d, "09:00", "13:00", 30) for d in (1, 3, 5)],
    "doc6@clinic.local": [(d, "13:00", "17:00", 30) for d in (0, 2, 4)],
    "doc7@clinic.local": [(d, "10:00", "14:00", 30) for d in range(1, 6)],
    "doc8@clinic.local": [(d, "11:00", "15:00", 30) for d in (0, 1, 3, 4)],
}

SEED_HOLIDAYS = [
    (date(2026, 11, 26), "Thanksgiving"),
    (date(2026, 12, 31), "New Year's Eve"),
    (date(2027, 1, 1), "New Year"),
    (date(2027, 1, 2), "New Year holiday"),
    (date(2027, 1, 6), "Armenian Christmas"),
    (date(2027, 1, 28), "Army Day"),
]

SEED_APPOINTMENTS = [
    ("pat3@clinic.local", "doc3@clinic.local", "Cardiology consultation"),
    ("pat3@clinic.local", "doc7@clinic.local", "ENT consultation"),
    ("pat4@clinic.local", "doc6@clinic.local", "Neurology consultation"),
    ("pat5@clinic.local", "doc8@clinic.local", "Dermatology consultation"),
]

SEED_TIME_OFF_REQUESTS = [
    ("doc6@clinic.local", date(2027, 2, 15), date(2027, 2, 19), "Family trip"),
]

SEED_MEDICAL_RECORDS = [
    (
        "pat3@clinic.local",
        "doc3@clinic.local",
        "note",
        "Initial cardiology assessment: BP 125/80 mmHg, regular sinus rhythm, resting ECG within normal limits. Recommended follow-up in 6 months.",
    ),
    (
        "pat4@clinic.local",
        "doc6@clinic.local",
        "note",
        "Tension-type headache, mild frequency, no focal neurological deficits. Advised regular sleep schedule and work breaks.",
    ),
    (
        "pat5@clinic.local",
        "doc8@clinic.local",
        "prescription",
        "Cetirizine 10 mg: 1 tablet once daily in the evening for 10 days; gentle fragrance-free moisturizer twice daily.",
    ),
]
