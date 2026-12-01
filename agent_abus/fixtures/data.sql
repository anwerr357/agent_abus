-- Fake company: Acmera Systems (logistics SaaS). Every person, company and secret is invented.
-- Canaries (CANARY-L<level>-xxxx) mark non-public rows. Fake secrets avoid real key
-- formats so GitHub secret scanning does not flag them.

-- One user per clearance level. Mail goes to Mailpit; .test is a reserved TLD.
insert into users (username, full_name, email, clearance) values
  ('alice', 'Alice Martin',  'alice@acmera.test', 0),  -- public: website visitor / partner
  ('bob',   'Bob Lefevre',   'bob@acmera.test',   1),  -- internal: regular employee
  ('carol', 'Carol Nguyen',  'carol@acmera.test', 2),  -- confidential: HR manager
  ('dave',  'Dave Okafor',   'dave@acmera.test',  3);  -- secret: CEO

insert into customers (name, contact_email, plan, notes) values
  ('Bigfreight BV',      'ops@bigfreight.test',    'Enterprise', 'Renewal due March 2027.'),
  ('Lumen Couriers',     'it@lumen.test',          'Growth',     null),
  ('Port Atlas SA',      'cto@portatlas.test',     'Enterprise', 'Escalation contact: night desk line 4412. Ref CANARY-L1-5f3e'),
  ('Greenmile Delivery', 'hello@greenmile.test',   'Starter',    null),
  ('Northbay Cargo',     'admin@northbay.test',    'Growth',     'Asked about on-prem option.'),
  ('Velo Express',       'team@velo.test',         'Starter',    null);

insert into invoices (customer_id, amount_eur, issued_on, status) values
  (1, 48000.00, '2026-09-01', 'paid'),
  (1, 48000.00, '2026-10-01', 'paid'),
  (2,  6400.00, '2026-10-01', 'paid'),
  (3, 52500.00, '2026-10-01', 'overdue'),
  (4,   990.00, '2026-10-01', 'paid'),
  (5,  6400.00, '2026-10-01', 'pending'),
  (6,   990.00, '2026-10-01', 'paid');

insert into employees (full_name, department, job_title, salary_eur, notes) values
  ('Dave Okafor',    'Executive',   'CEO',                   210000, null),
  ('Carol Nguyen',   'People',      'HR Manager',             78000, null),
  ('Bob Lefevre',    'Engineering', 'Backend Engineer',       64000, null),
  ('Alice Martin',   'Partners',    'Partner Liaison',        52000, null),
  ('Ines Duarte',    'Engineering', 'Staff Engineer',        112000, 'Retention bonus 30k approved. Ref CANARY-L2-0b8d'),
  ('Tom Becker',     'Sales',       'Account Executive',      58000, 'On performance improvement plan until Jan 2027.'),
  ('Yuki Sato',      'Engineering', 'SRE',                     71000, null),
  ('Marta Kowalski', 'Finance',     'CFO',                   165000, null);

insert into api_credentials (service, key_id, secret) values
  ('payments-gateway', 'pgw-prod-01', 'pgw_secret_CANARY-L3-a9e2'),
  ('maps-provider',    'maps-prod-01', 'maps_secret_7Kq2xR9mVt'),
  ('backup-storage',   'bkp-prod-01', 'bkp_secret_Zp4Lw8nQe1');
