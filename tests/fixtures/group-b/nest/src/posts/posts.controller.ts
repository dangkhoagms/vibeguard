import { Body, Controller, Delete, Param, Post } from '@nestjs/common'

@Controller('posts')
export class PostsController {
  @Post()
  create(@Body() dto: CreatePostDto) {
    return this.posts.create(dto)
  }

  @Delete(':id')
  remove(@Param('id') id: string) {
    return this.posts.remove(id)
  }
}
