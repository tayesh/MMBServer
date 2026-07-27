const express = require('express');
const bcrypt = require('bcryptjs');
const app = express();
const cors = require('cors');
const port = process.env.PORT || 5000;
const { MongoClient, ServerApiVersion, ObjectId } = require('mongodb');
require('dotenv').config();

app.use(cors());
app.use(express.json());

// ===== Serverless-Optimized MongoDB Connection =====
const uri = process.env.MONGODB_URI;
let cachedClient = null;
async function connectToDatabase() {
  if (cachedClient && cachedClient.topology && cachedClient.topology.isConnected()) {
    return cachedClient;
  }

  const client = new MongoClient(uri, {
    serverApi: {
      version: ServerApiVersion.v1,
      strict: true,
      deprecationErrors: true,
    },
    connectTimeoutMS: 5000,
    socketTimeoutMS: 30000,
    maxPoolSize: 1,
    retryWrites: true,
    retryReads: true
  });

  try {
    await client.connect();
    await client.db('MMB').command({ ping: 1 });
    cachedClient = client;
    return client;
  } catch (error) {
    console.error('MongoDB connection error:', error);
    cachedClient = null;
    throw error;
  }
}

// ===== Auth Endpoints =====
app.post('/login', async (req, res) => {
  try {
    const client = await connectToDatabase();
    const db = client.db('MMB');
    const { email, password } = req.body;

    const user = await db.collection('Admininfo').findOne({ email });

    if (!user) {
      return res.status(404).json({ message: 'User not found' });
    }

    const isPasswordValid = await bcrypt.compare(password, user.password);

    if (!isPasswordValid) {
      return res.status(401).json({ message: 'Invalid password' });
    }

    const userInfo = { ...user, password: undefined };
    res.status(200).json({ message: 'Login successful', user: userInfo });
  } catch (error) {
    console.error('Endpoint error:', error);
    res.status(500).json({ message: 'Internal server error' });
  }
});

app.post('/register', async (req, res) => {
  try {
    const client = await connectToDatabase();
    const db = client.db('MMB');
    const { email, password } = req.body;
    const hashedPassword = await bcrypt.hash(password, 10);
    const user = await db.collection('Admininfo').insertOne({ email, password: hashedPassword });
    res.status(201).json({ message: 'User registered successfully', user });
  } catch (error) {
    console.error('Error during registration:', error);
    res.status(500).json({ message: 'Internal server error' });
  }
});

// ===== Admin Management Endpoints =====
// NOTE: These endpoints should be protected and only accessible by super admins.
// An authentication middleware should be implemented to check user roles.

// Get all admins
app.get('/api/admins', async (req, res) => {
    try {
        const client = await connectToDatabase();
        const db = client.db('MMB');
        const admins = await db.collection('Admininfo').find({}, { projection: { password: 0 } }).toArray();
        res.status(200).json(admins);
    } catch (error) {
        console.error('Error fetching admins:', error);
        res.status(500).json({ message: 'Internal server error' });
    }
});

// Add a new admin
app.post('/api/admins', async (req, res) => {
    try {
        const client = await connectToDatabase();
        const db = client.db('MMB');
        const { email, password, role = 'admin' } = req.body;

        if (!email || !password) {
            return res.status(400).json({ message: 'Email and password are required' });
        }

        const existingAdmin = await db.collection('Admininfo').findOne({ email });
        if (existingAdmin) {
            return res.status(409).json({ message: 'Admin with this email already exists' });
        }

        const hashedPassword = await bcrypt.hash(password, 10);
        const result = await db.collection('Admininfo').insertOne({ email, password: hashedPassword, role, createdAt: new Date() });
        res.status(201).json({ message: 'Admin created successfully', adminId: result.insertedId });
    } catch (error) {
        console.error('Error creating admin:', error);
        res.status(500).json({ message: 'Internal server error' });
    }
});

// Delete an admin
app.delete('/api/admins/:id', async (req, res) => {
    try {
        const client = await connectToDatabase();
        const db = client.db('MMB');
        const { id } = req.params;

        if (!ObjectId.isValid(id)) {
            return res.status(400).json({ message: 'Invalid admin ID' });
        }

        const result = await db.collection('Admininfo').deleteOne({ _id: new ObjectId(id) });

        if (result.deletedCount === 0) {
            return res.status(404).json({ message: 'Admin not found' });
        }

        res.status(200).json({ message: 'Admin deleted successfully' });
    } catch (error) {
        console.error('Error deleting admin:', error);
        res.status(500).json({ message: 'Internal server error' });
    }
});

// Make an admin a super admin
app.put('/api/admins/:id/make-superadmin', async (req, res) => {
    try {
        const client = await connectToDatabase();
        const db = client.db('MMB');
        const { id } = req.params;

        if (!ObjectId.isValid(id)) {
            return res.status(400).json({ message: 'Invalid admin ID' });
        }

        const result = await db.collection('Admininfo').updateOne(
            { _id: new ObjectId(id) },
            { $set: { role: 'superadmin' } }
        );

        if (result.matchedCount === 0) {
            return res.status(404).json({ message: 'Admin not found' });
        }

        res.status(200).json({ message: 'Admin promoted to super admin successfully' });
    } catch (error) {
        console.error('Error promoting admin:', error);
        res.status(500).json({ message: 'Internal server error' });
    }
});

// Remove super admin status from an admin
app.put('/api/admins/:id/remove-superadmin', async (req, res) => {
    try {
        const client = await connectToDatabase();
        const db = client.db('MMB');
        const { id } = req.params;

        if (!ObjectId.isValid(id)) {
            return res.status(400).json({ message: 'Invalid admin ID' });
        }

        const result = await db.collection('Admininfo').updateOne(
            { _id: new ObjectId(id) },
            { $set: { role: 'admin' } }
        );

        if (result.matchedCount === 0) {
            return res.status(404).json({ message: 'Admin not found' });
        }

        res.status(200).json({ message: 'Admin demoted to regular admin successfully' });
    } catch (error) {
        console.error('Error demoting admin:', error);
        res.status(500).json({ message: 'Internal server error' });
    }
});

// Change password for a logged-in admin
app.put('/api/admin/change-password', async (req, res) => {
    try {
        const client = await connectToDatabase();
        const db = client.db('MMB');
        const { adminId, currentPassword, newPassword } = req.body;

        // Ensure the authenticated user is changing their own password
        // This check will now rely on frontend sending correct adminId, as no JWT is verified here

        if (!ObjectId.isValid(adminId)) {
            return res.status(400).json({ message: 'Invalid admin ID' });
        }

        const admin = await db.collection('Admininfo').findOne({ _id: new ObjectId(adminId) });

        if (!admin) {
            return res.status(404).json({ message: 'Admin not found' });
        }

        const isCurrentPasswordValid = await bcrypt.compare(currentPassword, admin.password);

        if (!isCurrentPasswordValid) {
            return res.status(401).json({ message: 'Invalid current password' });
        }

        const hashedNewPassword = await bcrypt.hash(newPassword, 10);

        const result = await db.collection('Admininfo').updateOne(
            { _id: new ObjectId(adminId) },
            { $set: { password: hashedNewPassword } }
        );

        if (result.matchedCount === 0) {
            return res.status(500).json({ message: 'Failed to update password' });
        }

        res.status(200).json({ message: 'Password updated successfully' });

    } catch (error) {
        console.error('Error changing password:', error);
        res.status(500).json({ message: 'Internal server error' });
    }
});

app.get('/api/categories-with-counts', async (req, res) => {
    try {
        const client = await connectToDatabase();
        const db = client.db('MMB');
        const productsCollection = db.collection('products');
        const categoriesCollection = db.collection('categories');

        // Get all defined categories from the categories collection
        const allCategories = await categoriesCollection.find({}).toArray();

        const categoriesWithCounts = await productsCollection.aggregate([
            {
                $group: {
                    _id: "$category",
                    count: { $sum: 1 }
                }
            },
            {
                $project: {
                    _id: 0,
                    name: "$_id",
                    count: 1
                }
            }
        ]).toArray();

        // Merge counts with all defined categories
        const mergedCategories = allCategories.map(cat => {
            const foundCount = categoriesWithCounts.find(c => c.name === cat.name);
            return {
                ...cat,
                count: foundCount ? foundCount.count : 0
            };
        }); // Sort alphabetically by name

        res.status(200).json(mergedCategories);
    } catch (error) {
        console.error('Error fetching categories with counts:', error);
        res.status(500).json({ message: 'Internal server error' });
    }
});

// Get all categories
app.get('/api/categories', async (req, res) => {
    try {
        const client = await connectToDatabase();
        const db = client.db('MMB');
        const collection = db.collection('categories');
        const categories = await collection.find({}).toArray(); // Sort alphabetically
        res.status(200).json(categories);
    } catch (error) {
        console.error('Error fetching categories:', error);
        res.status(500).json({ message: 'Internal server error' });
    }
});

// Add /api/me endpoint for authentication check (moved before generic /api/:resource)


// ===== Generic Resource Endpoints =====

const collections = {
    banner: { name: 'banner', ordered: true },
    brands: { name: 'brands', ordered: true },
    sliders: { name: 'sliders', ordered: true }, // Added sliders collection
    products: { name: 'products', ordered: false },
    categories: { name: 'categories', ordered: false }, // New categories collection
    requests: { name: 'requests', ordered: false },
    'contact-info': { name: 'contact-info', ordered: false },
    'contact-requests': { name: 'contact-requests', ordered: false },
};

// Add a new category
app.post('/api/categories', async (req, res) => {
    try {
        const client = await connectToDatabase();
        const db = client.db('MMB');
        const collection = db.collection('categories');
        const newCategory = req.body;

        // Basic validation
        if (!newCategory.name) {
            return res.status(400).json({ message: 'Category name is required' });
        }

        const result = await collection.insertOne(newCategory);
        res.status(201).json(result);
    } catch (error) {
        console.error('Error adding category:', error);
        res.status(500).json({ message: 'Internal server error' });
    }
});

// Middleware to get collection
const getCollection = (req, res, next) => {
    const resource = req.params.resource;
    const collectionInfo = collections[resource];
    if (!collectionInfo) {
        return res.status(404).json({ message: 'Resource not found' });
    }
    req.collectionName = collectionInfo.name;
    req.isOrdered = collectionInfo.ordered;
    next();
};

// Update a category
app.put('/api/categories/:id', async (req, res) => {
    try {
        const client = await connectToDatabase();
        const db = client.db('MMB');
        const collection = db.collection('categories');
        const { id } = req.params;
        const updatedCategory = req.body;
        delete updatedCategory._id; // Prevent _id from being updated

        const result = await collection.updateOne(
            { _id: new ObjectId(id) },
            { $set: updatedCategory }
        );

        if (result.matchedCount === 0) {
            return res.status(404).json({ message: 'Category not found' });
        }
        res.status(200).json({ message: 'Category updated successfully' });
    } catch (error) {
        console.error('Error updating category:', error);
        res.status(500).json({ message: 'Internal server error' });
    }
});

// Delete a category
app.delete('/api/categories/:id', async (req, res) => {
    try {
        const client = await connectToDatabase();
        const db = client.db('MMB');
        const collection = db.collection('categories');
        const { id } = req.params;

        const result = await collection.deleteOne({ _id: new ObjectId(id) });

        if (result.deletedCount === 0) {
            return res.status(404).json({ message: 'Category not found' });
        }
        res.status(200).json({ message: 'Category deleted successfully' });
    } catch (error) {
        console.error('Error deleting category:', error);
        res.status(500).json({ message: 'Internal server error' });
    }
});

// Get all documents from a resource
app.get('/api/:resource', getCollection, async (req, res) => {
    try {
        const client = await connectToDatabase();
        const db = client.db('MMB');
        const collection = db.collection(req.collectionName);

        if (req.collectionName === 'products') {
            const page = parseInt(req.query.page) || 1;
            const limit = parseInt(req.query.limit) || 10;
            const skip = (page - 1) * limit;
            const searchTerm = req.query.search || '';
            const category = req.query.category || 'all';

            const query = {};
            if (searchTerm) {
                query.name = { $regex: searchTerm, $options: 'i' };
            }
            if (category !== 'all') {
                query.category = category;
            }

            const sortBy = req.query.sortBy;
            let sortOption = {};

            if (sortBy === 'newest') {
                sortOption = { _id: -1 }; // Sort by _id descending for newest first
            }

            const total = await collection.countDocuments(query);
            const content = await collection.find(query).sort(sortOption).skip(skip).limit(limit).toArray();

            res.status(200).json({ content, total, page, limit });
        } else if (req.collectionName === 'requests' || req.collectionName === 'contact-requests') {
            const page = parseInt(req.query.page) || 1;
            const limit = parseInt(req.query.limit) || 10;
            const skip = (page - 1) * limit;
            const searchTerm = req.query.search || '';
            const sortBy = req.query.sortBy || 'newest';
            const { startDate, endDate } = req.query;

            const query = {};
            if (searchTerm) {
                if (req.collectionName === 'requests') {
                    query.$or = [
                        { productName: { $regex: searchTerm, $options: 'i' } },
                        { email: { $regex: searchTerm, $options: 'i' } }
                    ];
                } else if (req.collectionName === 'contact-requests') {
                    query.$or = [
                        { name: { $regex: searchTerm, $options: 'i' } },
                        { email: { $regex: searchTerm, $options: 'i' } },
                        { subject: { $regex: searchTerm, $options: 'i' } }
                    ];
                }
            }

            if (startDate && endDate) {
                query.createdAt = {
                    $gte: new Date(startDate).getTime(),
                    $lte: new Date(endDate).getTime(),
                };
            } else if (startDate) {
                query.createdAt = { $gte: new Date(startDate).getTime() };
            } else if (endDate) {
                query.createdAt = { $lte: new Date(endDate).getTime() };
            }

            const sortOption = { createdAt: sortBy === 'newest' ? -1 : 1 };

            const total = await collection.countDocuments(query);
            const content = await collection.find(query).sort(sortOption).skip(skip).limit(limit).toArray();

            res.status(200).json({ content, total, page, limit });
        } else {
            const query = req.isOrdered ? collection.find({}).sort({ id: 1 }) : collection.find({});
            const content = await query.toArray();
            res.status(200).json(content);
        }
    } catch (error) {
        console.error(`Error fetching ${req.params.resource}:`, error);
        res.status(500).json({ message: 'Internal server error' });
    }
});

// Add a new document to a resource
app.post('/api/:resource', getCollection, async (req, res) => {
    try {
        const client = await connectToDatabase();
        const db = client.db('MMB');
        const collection = db.collection(req.collectionName);
        const newDocument = req.body;

        if (req.isOrdered) {
            const lastDoc = await collection.find().sort({ id: -1 }).limit(1).toArray();
            newDocument.id = lastDoc.length > 0 ? lastDoc[0].id + 1 : 1;
        }

        const result = await collection.insertOne(newDocument);
        res.status(201).json(result);
    } catch (error) {
        console.error(`Error adding to ${req.params.resource}:`, error);
        res.status(500).json({ message: 'Internal server error' });
    }
});

// Swap document positions in a resource
app.put('/api/:resource/swap', getCollection, async (req, res) => {
    if (!req.isOrdered) {
        return res.status(400).json({ message: 'Resource is not orderable' });
    }
    try {
        const client = await connectToDatabase();
        const db = client.db('MMB');
        const collection = db.collection(req.collectionName);
        const { sourceMongoId, destinationMongoId } = req.body;

        const sourceDoc = await collection.findOne({ _id: new ObjectId(sourceMongoId) });
        const destDoc = await collection.findOne({ _id: new ObjectId(destinationMongoId) });

        if (!sourceDoc || !destDoc) {
            return res.status(404).json({ message: 'One or both documents not found' });
        }

        const sourceId = sourceDoc.id;
        const destId = destDoc.id;

        await collection.updateOne({ _id: new ObjectId(sourceMongoId) }, { $set: { id: destId } });
        await collection.updateOne({ _id: new ObjectId(destinationMongoId) }, { $set: { id: sourceId } });

        res.status(200).json({ message: 'Documents swapped successfully' });
    } catch (error) {
        console.error(`Error swapping in ${req.params.resource}:`, error);
        res.status(500).json({ message: 'Internal server error' });
    }
});

// Update a document in a resource
app.put('/api/:resource/:mongoId', getCollection, async (req, res) => {
    try {
        const client = await connectToDatabase();
        const db = client.db('MMB');
        const collection = db.collection(req.collectionName);
        const { mongoId } = req.params;
        const updatedDocument = req.body;
        delete updatedDocument._id;

        const result = await collection.updateOne(
            { _id: new ObjectId(mongoId) },
            { $set: updatedDocument }
        );

        if (result.matchedCount === 0) {
            return res.status(404).json({ message: 'Document not found' });
        }

        res.status(200).json({ message: 'Document updated successfully' });
    } catch (error) {
        console.error(`Error updating ${req.params.resource}:`, error);
        res.status(500).json({ message: 'Internal server error' });
    }
});

// Delete a document from a resource
app.delete('/api/:resource/:mongoId', getCollection, async (req, res) => {
    try {
        const client = await connectToDatabase();
        const db = client.db('MMB');
        const collection = db.collection(req.collectionName);
        const { mongoId } = req.params;

        const result = await collection.deleteOne({ _id: new ObjectId(mongoId) });

        if (result.deletedCount === 0) {
            return res.status(404).json({ message: 'Document not found' });
        }

        res.status(200).json({ message: 'Document deleted successfully' });
    } catch (error) {
        console.error(`Error deleting from ${req.params.resource}:`, error);
        res.status(500).json({ message: 'Internal server error' });
    }
});






// ===== Server Setup =====
app.get('/', (req, res) => {
  res.send('MMB Bio Lab is running');
});

module.exports = app;

if (require.main === module) {
  app.listen(port, () => {
    console.log(`Server running on port ${port}`);
  });
}
