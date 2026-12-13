<?php
namespace App\Http\Controllers;

use App\Models\Post;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;

class PostController extends Controller
{
    public function search(Request $request)
    {
        $q = $request->input('q');
        return Post::whereRaw("title like '%" . $q . "%'")->get();
    }

    public function searchSafe(Request $request)
    {
        return DB::select('select * from posts where title = ?', [$request->input('q')]);
    }

    public function store(Request $request)
    {
        return Post::create($request->all());
    }

    public function storeSafe(Request $request)
    {
        return Post::create($request->validated());
    }
}
