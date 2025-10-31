from bson import ObjectId
from datetime import datetime, timedelta, timezone
from typing import List, Optional
import os
from fastapi import FastAPI, Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from pydantic import BaseModel, Field, validator, EmailStr
import motor.motor_asyncio
import bcrypt
from jose import JWTError, jwt
from dotenv import load_dotenv
import secrets

# Load environment variables
load_dotenv()

# FastAPI app setup
app = FastAPI(
    title="E-Commerce API",
    description="A simple e-commerce API with admin and customer roles",
    version="1.0.0"
)

# Configuration
MONGO_URI = os.getenv("MONGO_URI", "mongodb://localhost:27017/ecommerce-python")
# Generate a secure JWT secret if not provided
JWT_SECRET = os.getenv("JWT_SECRET", secrets.token_urlsafe(32))
ALGORITHM = os.getenv("JWT_ALGORITHM", "HS256")
ACCESS_TOKEN_EXPIRE_MINUTES = 30

# MongoDB connection (async)
client = motor.motor_asyncio.AsyncIOMotorClient(MONGO_URI)
db = client.ecommerce
users = db.users
products = db.products
orders = db.orders

# JWT setup
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="auth/login")

def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verify a plain password against a hashed one."""
    return bcrypt.checkpw(
        plain_password.encode('utf-8'),
        hashed_password.encode('utf-8')
    )

def get_password_hash(password: str) -> str:
    """Hash a plain password."""
    return bcrypt.hashpw(
        password.encode('utf-8'),
        bcrypt.gensalt()
    ).decode('utf-8')

def create_access_token(data: dict) -> str:
    """Create a JWT access token."""
    to_encode = data.copy()
    expire = datetime.now(timezone.utc) + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    to_encode.update({"exp": expire})
    encoded_jwt = jwt.encode(to_encode, JWT_SECRET, algorithm=ALGORITHM)
    return encoded_jwt

async def get_current_user(token: str = Depends(oauth2_scheme)):
    """Dependency to get the current user from JWT token."""
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=[ALGORITHM])
        username: str = payload.get("sub")
        user_id: str = payload.get("user_id")
        if username is None or user_id is None:
            raise credentials_exception
        
        # Validate ObjectId format
        try:
            user = await users.find_one({"_id": ObjectId(user_id)})
        except Exception:
            raise credentials_exception
            
        if user is None:
            raise credentials_exception
        user["_id"] = str(user["_id"])
        return user
    except (JWTError, ValueError):
        raise credentials_exception

async def get_current_active_user(current_user: dict = Depends(get_current_user)):
    """Ensure the current user is active."""
    if current_user is None:
        raise HTTPException(status_code=400, detail="Inactive user")
    return current_user

async def admin_required(current_user: dict = Depends(get_current_active_user)):
    """Dependency for admin-only access."""
    if current_user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Not enough permissions - admin only")
    return current_user

async def customer_required(current_user: dict = Depends(get_current_active_user)):
    """Dependency for customer-only access."""
    if current_user.get("role") != "customer":
        raise HTTPException(status_code=403, detail="Not enough permissions - customer only")
    return current_user

# Pydantic models for request/response validation
class UserCreate(BaseModel):
    username: str = Field(..., min_length=3, max_length=50)
    email: EmailStr
    password: str = Field(..., min_length=8, max_length=72)
    role: str = Field(default="customer")
    
    @validator('role')
    def validate_role(cls, v):
        if v not in ["admin", "customer"]:
            raise ValueError("Role must be 'admin' or 'customer'")
        return v

class UserOut(BaseModel):
    id: str
    username: str
    email: str
    role: str

class Token(BaseModel):
    access_token: str
    token_type: str = "bearer"

class ProductCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=200)
    description: str = Field(..., min_length=1, max_length=1000)
    price: float = Field(..., gt=0)
    stock: int = Field(..., ge=0)
    
    @validator('price')
    def validate_price(cls, v):
        if v <= 0:
            raise ValueError("Price must be greater than 0")
        return round(v, 2)

class ProductUpdate(BaseModel):
    name: Optional[str] = Field(None, min_length=1, max_length=200)
    description: Optional[str] = Field(None, min_length=1, max_length=1000)
    price: Optional[float] = Field(None, gt=0)
    stock: Optional[int] = Field(None, ge=0)
    
    @validator('price')
    def validate_price(cls, v):
        if v is not None and v <= 0:
            raise ValueError("Price must be greater than 0")
        return round(v, 2) if v is not None else v

class ProductOut(BaseModel):
    id: str
    name: str
    description: str
    price: float
    stock: int

class OrderItem(BaseModel):
    product_id: str
    quantity: int = Field(..., gt=0)
    
    @validator('quantity')
    def validate_quantity(cls, v):
        if v <= 0:
            raise ValueError("Quantity must be greater than 0")
        return v

class OrderCreate(BaseModel):
    products: List[OrderItem] = Field(..., min_items=1)

class OrderOut(BaseModel):
    id: str
    customer_id: str
    products: List[dict]
    total: float
    status: str
    created_at: Optional[str] = None

class OrderStatusUpdate(BaseModel):
    status: str = Field(...)
    
    @validator('status')
    def validate_status(cls, v):
        if v not in ["pending", "processing", "shipped", "delivered", "cancelled"]:
            raise ValueError("Invalid status")
        return v

# Utility function to validate ObjectId
def validate_object_id(id_str: str) -> ObjectId:
    """Validate and convert string to ObjectId."""
    try:
        return ObjectId(id_str)
    except Exception:
        raise HTTPException(status_code=400, detail=f"Invalid ID format: {id_str}")

# Authentication endpoints
@app.post("/auth/register", response_model=UserOut, summary="Register a new user", status_code=status.HTTP_201_CREATED)
async def register(user: UserCreate):
    """Register a new user (role: admin or customer)."""
    existing = await users.find_one({"$or": [{"username": user.username}, {"email": user.email}]})
    if existing:
        raise HTTPException(status_code=400, detail="Username or email already registered")
    
    hashed_password = get_password_hash(user.password)
    insert_dict = {
        "username": user.username,
        "email": user.email,
        "role": user.role,
        "password": hashed_password,
        "created_at": datetime.now(timezone.utc)
    }
    result = await users.insert_one(insert_dict)
    return UserOut(
        id=str(result.inserted_id),
        username=user.username,
        email=user.email,
        role=user.role
    )

@app.post("/auth/login", response_model=Token, summary="Login user")
async def login(form_data: OAuth2PasswordRequestForm = Depends()):
    """Login and get JWT token."""
    user = await users.find_one({"username": form_data.username})
    if not user or not verify_password(form_data.password, user["password"]):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )
    access_token = create_access_token(
        data={"sub": user["username"], "user_id": str(user["_id"])}
    )
    return Token(access_token=access_token)

# Product management endpoints
@app.get("/products", response_model=List[ProductOut], summary="List all products")
async def list_products(skip: int = 0, limit: int = 100):
    """List all available products (public)."""
    prods = []
    async for p in products.find({}).skip(skip).limit(limit):
        prods.append(ProductOut(
            id=str(p["_id"]),
            name=p["name"],
            description=p["description"],
            price=p["price"],
            stock=p["stock"]
        ))
    return prods

@app.get("/products/{product_id}", response_model=ProductOut, summary="Get a product")
async def get_product(product_id: str):
    """Get a specific product by ID (public)."""
    obj_id = validate_object_id(product_id)
    p = await products.find_one({"_id": obj_id})
    if not p:
        raise HTTPException(status_code=404, detail="Product not found")
    return ProductOut(
        id=str(p["_id"]),
        name=p["name"],
        description=p["description"],
        price=p["price"],
        stock=p["stock"]
    )

@app.post("/products", response_model=ProductOut, summary="Create product", status_code=status.HTTP_201_CREATED)
async def create_product(product: ProductCreate, current_user: dict = Depends(admin_required)):
    """Create a new product (admin only)."""
    product_dict = product.dict()
    product_dict["created_at"] = datetime.now(timezone.utc)
    result = await products.insert_one(product_dict)
    inserted_id = result.inserted_id
    p = await products.find_one({"_id": inserted_id})
    return ProductOut(
        id=str(p["_id"]),
        name=p["name"],
        description=p["description"],
        price=p["price"],
        stock=p["stock"]
    )

@app.put("/products/{product_id}", response_model=ProductOut, summary="Update product")
async def update_product(product_id: str, product: ProductUpdate, current_user: dict = Depends(admin_required)):
    """Update a product (admin only). Only updates provided fields."""
    obj_id = validate_object_id(product_id)
    p = await products.find_one({"_id": obj_id})
    if not p:
        raise HTTPException(status_code=404, detail="Product not found")
    
    # Only update fields that are provided
    update_data = {k: v for k, v in product.dict().items() if v is not None}
    if not update_data:
        raise HTTPException(status_code=400, detail="No fields to update")
    
    update_data["updated_at"] = datetime.now(timezone.utc)
    await products.update_one({"_id": obj_id}, {"$set": update_data})
    updated_p = await products.find_one({"_id": obj_id})
    return ProductOut(
        id=str(updated_p["_id"]),
        name=updated_p["name"],
        description=updated_p["description"],
        price=updated_p["price"],
        stock=updated_p["stock"]
    )

@app.delete("/products/{product_id}", status_code=status.HTTP_204_NO_CONTENT, summary="Delete product")
async def delete_product(product_id: str, current_user: dict = Depends(admin_required)):
    """Delete a product (admin only)."""
    obj_id = validate_object_id(product_id)
    result = await products.delete_one({"_id": obj_id})
    if result.deleted_count == 0:
        raise HTTPException(status_code=404, detail="Product not found")

# Order management endpoints
@app.post("/orders", response_model=OrderOut, summary="Create order", status_code=status.HTTP_201_CREATED)
async def create_order(order: OrderCreate, current_user: dict = Depends(customer_required)):
    """Create a new order (customer only). Updates stock atomically."""
    total = 0.0
    order_products = []
    
    # Validate all products and check stock first
    product_updates = []
    for item in order.products:
        obj_id = validate_object_id(item.product_id)
        prod = await products.find_one({"_id": obj_id})
        
        if not prod:
            raise HTTPException(status_code=404, detail=f"Product {item.product_id} not found")
        
        if prod["stock"] < item.quantity:
            raise HTTPException(
                status_code=400, 
                detail=f"Insufficient stock for product '{prod['name']}'. Available: {prod['stock']}, Requested: {item.quantity}"
            )
        
        item_total = prod["price"] * item.quantity
        total += item_total
        order_products.append({
            "product_id": str(prod["_id"]),
            "product_name": prod["name"],
            "quantity": item.quantity,
            "price": prod["price"],
            "subtotal": item_total
        })
        product_updates.append((obj_id, item.quantity))
    
    # Update stock atomically for all products
    for i, (prod_id, quantity) in enumerate(product_updates):
        result = await products.update_one(
            {"_id": prod_id, "stock": {"$gte": quantity}},
            {"$inc": {"stock": -quantity}}
        )
        if result.modified_count == 0:
            # Rollback: restore stock for previously updated products
            for j in range(i):
                prev_id, prev_qty = product_updates[j]
                await products.update_one(
                    {"_id": prev_id},
                    {"$inc": {"stock": prev_qty}}
                )
            raise HTTPException(
                status_code=400,
                detail="Order failed due to concurrent stock update. Please try again."
            )
    
    # Create order
    order_dict = {
        "customer_id": str(current_user["_id"]),
        "products": order_products,
        "total": round(total, 2),
        "status": "pending",
        "created_at": datetime.now(timezone.utc)
    }
    result = await orders.insert_one(order_dict)
    inserted = await orders.find_one({"_id": result.inserted_id})
    
    return OrderOut(
        id=str(inserted["_id"]),
        customer_id=inserted["customer_id"],
        products=inserted["products"],
        total=inserted["total"],
        status=inserted["status"],
        created_at=inserted["created_at"].isoformat() if "created_at" in inserted else None
    )

@app.get("/orders", response_model=List[OrderOut], summary="List orders")
async def list_orders(current_user: dict = Depends(get_current_active_user), skip: int = 0, limit: int = 100):
    """List orders: all for admin, own for customer."""
    if current_user["role"] == "admin":
        cursor = orders.find({}).skip(skip).limit(limit).sort("created_at", -1)
    else:
        cursor = orders.find({"customer_id": str(current_user["_id"])}).skip(skip).limit(limit).sort("created_at", -1)
    
    order_list = []
    async for o in cursor:
        order_list.append(OrderOut(
            id=str(o["_id"]),
            customer_id=o["customer_id"],
            products=o["products"],
            total=o["total"],
            status=o["status"],
            created_at=o["created_at"].isoformat() if "created_at" in o else None
        ))
    return order_list

@app.get("/orders/{order_id}", response_model=OrderOut, summary="Get order")
async def get_order(order_id: str, current_user: dict = Depends(get_current_active_user)):
    """Get a specific order: own for customer, any for admin."""
    obj_id = validate_object_id(order_id)
    o = await orders.find_one({"_id": obj_id})
    if not o:
        raise HTTPException(status_code=404, detail="Order not found")
    
    if current_user["role"] != "admin" and o["customer_id"] != str(current_user["_id"]):
        raise HTTPException(status_code=403, detail="Not enough permissions")
    
    return OrderOut(
        id=str(o["_id"]),
        customer_id=o["customer_id"],
        products=o["products"],
        total=o["total"],
        status=o["status"],
        created_at=o["created_at"].isoformat() if "created_at" in o else None
    )

@app.patch("/orders/{order_id}/status", response_model=OrderOut, summary="Update order status")
async def update_order_status(order_id: str, status_update: OrderStatusUpdate, current_user: dict = Depends(admin_required)):
    """Update order status (admin only)."""
    obj_id = validate_object_id(order_id)
    o = await orders.find_one({"_id": obj_id})
    if not o:
        raise HTTPException(status_code=404, detail="Order not found")
    
    await orders.update_one(
        {"_id": obj_id},
        {"$set": {"status": status_update.status, "updated_at": datetime.now(timezone.utc)}}
    )
    updated_o = await orders.find_one({"_id": obj_id})
    
    return OrderOut(
        id=str(updated_o["_id"]),
        customer_id=updated_o["customer_id"],
        products=updated_o["products"],
        total=updated_o["total"],
        status=updated_o["status"],
        created_at=updated_o["created_at"].isoformat() if "created_at" in updated_o else None
    )

# Health check endpoint
@app.get("/health", summary="Health check")
async def health_check():
    """Check if the API is running."""
    return {"status": "healthy", "timestamp": datetime.now(timezone.utc).isoformat()}

# Startup event to seed sample products
@app.on_event("startup")
async def startup_event():
    """Seed sample products on startup (for demo) and create indexes."""
    # Create indexes for better performance
    await users.create_index("username", unique=True)
    await users.create_index("email", unique=True)
    await products.create_index("name")
    await orders.create_index("customer_id")
    await orders.create_index("created_at")
    
    # Seed products only if collection is empty
    count = await products.count_documents({})
    if count == 0:
        sample_products = [
            {
                "name": "Laptop",
                "description": "High-performance gaming laptop",
                "price": 1299.99,
                "stock": 10,
                "created_at": datetime.now(timezone.utc)
            },
            {
                "name": "Smartphone",
                "description": "Latest model smartphone",
                "price": 799.99,
                "stock": 25,
                "created_at": datetime.now(timezone.utc)
            },
            {
                "name": "Headphones",
                "description": "Wireless noise-cancelling headphones",
                "price": 199.99,
                "stock": 50,
                "created_at": datetime.now(timezone.utc)
            }
        ]
        await products.insert_many(sample_products)
        print("Sample products seeded.")
    else:
        print(f"Products collection already has {count} documents. Skipping seed.")

@app.on_event("shutdown")
async def shutdown_event():
    """Close the MongoDB client on shutdown to allow threads to clean up properly."""
    client.close()
    print("MongoDB client closed.")

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)