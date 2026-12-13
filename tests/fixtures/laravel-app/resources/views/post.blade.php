<form method="post">
    {!! csrf_field() !!}
</form>
<h1>{{ $post->title }}</h1>
<div>{!! $post->body !!}</div>
