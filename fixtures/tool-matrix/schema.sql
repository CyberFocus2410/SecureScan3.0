CREATE TABLE customer_kyc (
    id SERIAL PRIMARY KEY,
    aadhaar VARCHAR(12) NOT NULL,
    pan_number VARCHAR(10) NOT NULL,
    bank_account VARCHAR(32)
);
