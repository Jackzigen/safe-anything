class DownloadsController < ApplicationController
  def show
    send_file "/srv/files/#{params[:name]}"
  end

  def raw
    render plain: File.read(params[:path])
  end

  def safe
    send_file Rails.root.join("public", "files", File.basename(params[:name]))
  end

  def fixed
    send_file "/srv/files/manual.pdf"
  end
end
Open3.capture2("convert #{params[:f]} out.png")
