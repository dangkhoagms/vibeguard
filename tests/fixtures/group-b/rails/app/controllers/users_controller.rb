class UsersController < ApplicationController
  def update
    @user = User.find(params[:id])
    @user.update(params.require(:user).permit!)
  end

  def search
    @users = User.where("name LIKE '%#{params[:q]}%'")
    @safe = User.where("name = ?", params[:q])
  end

  def bio
    render html: @user.bio.html_safe
  end
end
