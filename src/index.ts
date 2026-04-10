import { PrismaClient } from './generated/prisma/edge'
import { withAccelerate } from '@prisma/extension-accelerate'
import { Hono } from 'hono'
import { env } from 'hono/adapter'
import bcrypt from 'bcryptjs'
import { jwt, sign } from 'hono/jwt'

type Bindings = {
  DATABASE_URL: string,
  SECRET_KEY: string
}
 
type Body = {
  email: string,
  password: string
}

const app = new Hono<{ Bindings: Bindings }>()

app.post('/signup', async (c) => {

  const { DATABASE_URL } = env<{ DATABASE_URL: string }>(c)

  const prisma = new PrismaClient({
    accelerateUrl: DATABASE_URL
  }).$extends(withAccelerate())

  const body: Body = await c.req.json();
  
  const exists = await prisma.user.findFirst({
    where: {
      email: body.email
    }
  })
  if(exists) {
    return c.json({
      message: "The user already exists!"
    }, 411)
  }
  const user = await prisma.user.create({
    data: {
      email: body.email,
      password: await bcrypt.hash(body.password, 10)
    },
    select: {
      id: true
    }
  })

  console.log(user);

  return c.text(`The user created successfully with id: ${user.id}`);
});

app.post('/signin', async (c) => {
  const { DATABASE_URL } = env<{ DATABASE_URL: string }>(c)

  const prisma = new PrismaClient({
    accelerateUrl: DATABASE_URL
  }).$extends(withAccelerate())

  const body = await c.req.json();
  const user = await prisma.user.findFirst({
    where: {
      email: body.email
    }
  })
  if(!user) {
    return c.json({
      message: "The user does not exist, please signup first."
    }, 404)
  }
  if(!await bcrypt.compare(body.password, user.password)) {
    return c.json({
      message: "The password is not correct!"
    }, 401)
  }
  const payload = {
    email: user.email,
    alg: 'HS256',
    exp: Math.floor(Date.now() / 1000) + 60 * 5
  }
  const { SECRET_KEY } = env<{ SECRET_KEY: string }>(c);
  const token = await sign(payload, SECRET_KEY);

  return c.json({
    message: "You have successfully signed in",
    token: token
  });

});

app.use('/auth/*', (c, next) => {
  const jwtMiddleware = jwt({
    secret: c.env.SECRET_KEY,
    alg: 'HS256'
  })
  return jwtMiddleware(c, next)
})

app.get('/auth/todo', async (c) => {
  const { DATABASE_URL } = env<{ DATABASE_URL: string }>(c)

  const prisma = new PrismaClient({
    accelerateUrl: DATABASE_URL
  }).$extends(withAccelerate())

  const user = c.get('jwtPayload') as { email: string; exp: number };
  const userData = await prisma.user.findUnique({
    where: {
      email: user.email
    }
  })
  if(!user) {
    return c.json({
      message: "The user is not found!"
    }, 401)
  }
  const todos = await prisma.task.findMany({
    where: {
      userId: userData.id
    }
  })
  return c.json(todos);
})

app.post('/auth/add-todo', async (c) => {
  const { email } = c.get('jwtPayload')as { email: string; exp: number };

  const body: {task: string}[] = await c.req.json();

  const { DATABASE_URL } = env<{ DATABASE_URL: string }>(c)

  const prisma = new PrismaClient({
    accelerateUrl: DATABASE_URL
  }).$extends(withAccelerate())

  const userData = await prisma.user.findUnique({
    where: {
      email: email
    }
  })

  if(!userData) {
    return c.json({
      message: "The user is not found!"
    }, 401)
  }

  await prisma.task.createMany({
    data: body.map((item) => ({
      task: item.task,
      userId: userData.id
    }))
  })
  
  return c.text('The todos have been created succesfully!');
})

export default app;