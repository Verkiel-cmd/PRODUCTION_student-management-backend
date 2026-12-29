import cloudinaryPkg from 'cloudinary';
import createCloudinaryStorage from 'multer-storage-cloudinary';
import multer from 'multer';

const {
    v2: cloudinary
} = cloudinaryPkg;

cloudinary.config({
    cloud_name: process.env.CLOUDINARY_CLOUD_NAME,
    api_key: process.env.CLOUDINARY_API_KEY,
    api_secret: process.env.CLOUDINARY_API_SECRET,
});

const storage = new createCloudinaryStorage ({
    cloudinary: cloudinaryPkg,
    params: {
        folder: 'student-management/profile-pics',
        allowed_formats: ['jpg', 'jpeg', 'png', 'webp'],
        transformation: [{ width: 400, height: 400, crop:'fill'}],
    }
})

const upload = multer({
    storage,
    limits: { fileSize: 3 * 1024 * 1024 },
    fileFilter: (req, file, cb) => {
        const allowed = ['image/jpeg', 'image/png', 'image/webp'];
        cb(null, allowed.includes(file.mimetype));
    },
});

export { cloudinary, upload };