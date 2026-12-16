# Training edition: instructor guide and pilot kit

CyberShield's **Guided lessons** turn the tools into a short course. Eight lessons, each with a plain explanation, a link to the tool that shows the idea, and an exercise that is checked by the server. Exercise numbers are generated per student from a keyed hash of the student and lesson, so two students next to each other get different ciphertexts, hashes and keys. The right answer is never sent to the browser; the worked solution appears only after a correct answer.

| # | Lesson | Tool it uses | Level | Minutes |
| --- | --- | --- | --- | --- |
| 1 | Break a Caesar cipher | Encryption & Decryption Lab | Beginner | 10 |
| 2 | Hash a word with SHA-256 | Hash Generator | Beginner | 5 |
| 3 | Identify a hash by its length | Hash Generator | Beginner | 5 |
| 4 | Measure password strength in bits | Password Security Analyzer | Beginner | 10 |
| 5 | Crack a single-byte XOR | Cryptographic Attack Simulator | Intermediate | 10 |
| 6 | Find an RSA private key (toy numbers) | Public Key Cryptography Toolkit | Intermediate | 15 |
| 7 | Spot the security mistake | Code Security | Beginner | 10 |
| 8 | Read email authentication results | Email & Communication Security | Intermediate | 10 |

## Setting up a class
1. Run CyberShield on one machine in production mode (see the README), or on each lab computer as a desktop app for solo use.
2. The first account becomes the **owner** (the instructor). The organization is the class.
3. Add students on the *Authentication & Access Control* page, either with **Invite by link** (the student chooses a password) or by creating the account yourself. Give students the **Viewer** role: they can do lessons but cannot run other server actions.
4. Open **Guided lessons**. Instructors and admins see a **Class progress** table (finished lessons and attempts per student) and can download it as CSV.

Without an account (desktop app or development mode) lessons still work; progress is kept in that browser only and the instructor view is not available.

## Suggested four-week syllabus (about 1 hour per week)
- **Week 1, secrets and fingerprints:** lessons 2, 3, 4. Discuss why passwords are hashed and what entropy does and does not tell you.
- **Week 2, old and new ciphers:** lessons 1, 5. Then use the Encryption Lab to compare Caesar, XOR and AES on the same sentence.
- **Week 3, public keys:** lesson 6, then generate a key pair and sign a document in the Signatures page.
- **Week 4, real-world mistakes:** lessons 7, 8. Students scan a small piece of their own code and read an email header.

## What students can and cannot do
- Lessons use only safe, local data. Nothing is sent to other systems.
- Scans of public websites need the student to confirm they are authorized, and CyberShield contains no exploit tools.

## Limits you should know about
- Answers are short, so a determined student can still share a method (not an answer). Per-student numbers stop copy-paste of answers.
- Eight lessons are a starter set, not a full curriculum. There are no quizzes, grades, certificates or deadlines yet.
- Progress and the class view depend on accounts; anonymous progress can be cleared by the student.
- The lesson wording has been checked by the author only, not by a teacher or beginners. Treat the first class as a pilot.

## Pilot checklist
1. Install on two lab computers and one instructor machine; confirm the app opens and a student account can finish lesson 2.
2. Run one 45-minute session with 5 to 10 students. Watch where they get stuck; do not help until they ask.
3. Collect the feedback form below and the class CSV.
4. Decide what to change before a second class.

## Student feedback form (copy into any form tool)
1. Which lesson was easiest? Which was hardest?
2. Was any instruction unclear? Which one?
3. Did the exercise numbers make sense without extra help? (yes / mostly / no)
4. How long did each lesson really take?
5. What would you want to learn next?
6. Would you use this again on your own? (yes / maybe / no) Why?

## For the instructor
1. Did every student get a different exercise?
2. Did anything in the app block a student (permissions, sign-in, install)?
3. Which lessons need more explanation?
4. What would make you pay for this, and how much per student or class would feel fair?
