User.where("name = '#{params[:name]}'")
User.where(name: params[:name])
system("convert #{params[:file]} out.png")
obj = Marshal.load(data)
<%= raw @comment.body %>
obj = YAML.unsafe_load(data)
obj = Marshal.restore(data)
obj = YAML.safe_load(data)
a = YAML.unsafe_load(data); b = YAML.safe_load(other)
a = YAML.load(data, permitted_classes: [Date])
q = "SELECT id\nFROM users WHERE id = #{id}"
msg = "selected\n#{n} files from #{dir}"
eval params[:expr]
User.class_eval("def #{params[:name]}; end")
JWT.decode(token, nil, false)
