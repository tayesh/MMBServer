const { MongoClient } = require('mongodb');
const bcrypt = require('bcryptjs');
require('dotenv').config({ path: './.env' }); // Ensure dotenv loads from the correct path

const uri = process.env.MONGODB_URI;
const client = new MongoClient(uri);

async function hashExistingPasswords() {
    try {
        await client.connect();
        const database = client.db('MMB'); // Replace 'MMB' with your database name if different
        const adminCollection = database.collection('Admininfo');

        console.log('Connected to MongoDB. Fetching admin users...');

        const admins = await adminCollection.find({}).toArray();
        let updatedCount = 0;

        for (const admin of admins) {
            // Check if the password looks like a plain text password (not already hashed)
            // A bcrypt hash typically starts with $2a$, $2b$, or $2y$ and is much longer than a simple password
            if (admin.password && !admin.password.startsWith('$2a$') && !admin.password.startsWith('$2b$') && !admin.password.startsWith('$2y$')) {
                console.log(`Hashing password for admin: ${admin.email}`);
                const hashedPassword = await bcrypt.hash(admin.password, 10);
                await adminCollection.updateOne(
                    { _id: admin._id },
                    { $set: { password: hashedPassword } }
                );
                updatedCount++;
                console.log(`Updated password for ${admin.email}`);
            } else if (admin.password) {
                console.log(`Password for admin: ${admin.email} is already hashed. Skipping.`);
            } else {
                console.log(`Admin: ${admin.email} has no password. Skipping.`);
            }
        }

        console.log(`\nFinished. Total passwords updated: ${updatedCount}`);

    } catch (error) {
        console.error('Error during password hashing process:', error);
    } finally {
        await client.close();
        console.log('MongoDB connection closed.');
    }
}

hashExistingPasswords();