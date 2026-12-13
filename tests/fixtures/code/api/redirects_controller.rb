class RedirectsController < ApplicationController
  def back
    redirect_to params[:return_to]
  end

  def next_page
    redirect_to(params.fetch(:next), allow_other_host: true)
  end

  def checked
    redirect_to params[:return_to], allow_other_host: false
  end

  def home
    redirect_to root_path
  end

  def show
    redirect_to post_path(params[:id])
  end

  def checked_on_next_line
    redirect_to params[:return_to],
                allow_other_host: false
  end

  def checked_in_parens
    redirect_to(
      params[:return_to],
      allow_other_host: false
    )
  end

  def option_only_in_a_comment
    redirect_to params[:return_to] # , allow_other_host: false
  end

  def option_only_in_a_string
    redirect_to params.fetch(:next, ", allow_other_host: false")
  end
end
